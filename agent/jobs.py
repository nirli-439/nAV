"""On-demand scan jobs (manual / quick / full / usb), the scheduler, and signature updates."""
import concurrent.futures as cf
import logging
import os
import string
import threading
import time
import uuid

import win32api
import win32con
import win32file

import actions
import config
import store
import updater

log = logging.getLogger("jobs")
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
# package / browser caches: huge, rewritten constantly, and checked by real-time protection when used.
# Quick and full scans skip them (a folder you pick yourself is still scanned in full).
CACHE_DIRS = ("\\npm-cache\\", "\\.nuget\\packages\\", "\\nuget\\v3-cache\\", "\\pip\\cache\\",
              "\\ms-playwright\\", "\\cache_data\\", "\\code cache\\", "\\gpucache\\", "\\.gradle\\caches\\",
              "\\.m2\\repository\\", "\\.cargo\\registry\\", "\\go\\pkg\\mod\\", "\\yarn\\cache\\",
              "\\pnpm\\store\\", "\\windows\\winsxs\\", "\\windows\\installer\\", "\\$recycle.bin\\")


class ScanJob:
    def __init__(self, kind, paths, pool, rt, opts=None, background=False):
        self.id = uuid.uuid4().hex[:10]
        self.threads = 1 if background else pool.size      # scheduled scans: one file at a time
        self.kind, self.paths, self.pool, self.rt = kind, paths, pool, rt
        self.opts = dict(config.load()["scan"], **(opts or {}))
        self.cancel = False
        self.s = {"id": self.id, "kind": kind, "path": "; ".join(paths), "started": time.time(),
                  "finished": None, "state": "running", "scanned": 0, "total": None, "estimate": 0,
                  "bytes": 0, "threats": 0, "alerts": 0, "errors": 0, "by_type": {}, "findings": [],
                  "current": "", "error": None}
        self.lock = threading.Lock()

    def files(self):
        excl = lambda p: self.rt.excluded(p, "scan")       # noqa: E731
        for root in self.paths:
            if os.path.isfile(root):
                yield root                                  # a file you picked yourself is always scanned
                continue
            # a folder you asked to scan yourself is scanned even if it is excluded; quick, full and USB scans skip it
            check = excl if self.kind in ("quick", "full", "usb") or not excl(os.path.join(root, "x")) else (lambda p: False)
            if self.kind in ("quick", "full"):
                base = check
                check = lambda p, base=base: any(c in p.lower() for c in CACHE_DIRS) or base(p)   # noqa: E731
            for dp, dn, fn in os.walk(root):
                if self.cancel:
                    return
                dn[:] = [d for d in dn if not check(os.path.join(dp, d) + os.sep + "x")]
                for f in fn:
                    p = os.path.join(dp, f)
                    if not check(p):
                        yield p

    def count(self):
        n = 0
        for _ in self.files():
            n += 1
            if n % 500 == 0:
                self.s["estimate"] = n
            if self.cancel:
                return
        self.s["total"] = self.s["estimate"] = n

    def one(self, path):
        if self.cancel:
            return
        self.s["current"] = path
        r = self.pool.scan(path, self.opts)
        with self.lock:
            self.s["scanned"] += 1
            if not r.get("ok"):
                if r.get("fatal") or r.get("error") not in ("I/O error",):
                    self.s["errors"] += 1
                return
            res = r["result"]
            self.s["bytes"] += int(res.get("size") or 0)
            ft = res.get("file_type") or "OTHER"
            self.s["by_type"][ft] = self.s["by_type"].get(ft, 0) + 1
        if res["found"]:
            d = actions.handle(path, res, "scan:" + self.kind)
            if d.get("action") == "allowed":
                return
            heur = actions.is_weak(res)
            with self.lock:
                self.s["alerts" if heur else "threats"] += 1
                self.s["findings"].append({"path": path, "name": res["malware_name"], "scanner": res["scanner_id"],
                                           "score": res["heuristic_score"], "action": d.get("action"),
                                           "vault_id": d.get("vault_id")})

    def run(self):
        store.add_event("scan", "info", "%s scan started" % self.kind.title(), self.s["path"], "scan")
        if self.kind == "usb":
            actions.notify("%s scan started" % ("USB" if self.kind == "usb" else self.kind.title()),
                           "nAV is scanning %s" % (self.s["path"] if self.kind == "usb" else
                                                   "your important folders" if self.kind == "quick" else "all drives"),
                           "scans", "info")
        threading.Thread(target=self.count, daemon=True).start()
        try:
            with cf.ThreadPoolExecutor(self.threads) as ex:
                pending = set()
                for f in self.files():
                    if self.cancel:
                        break
                    pending.add(ex.submit(self.one, f))
                    if len(pending) >= self.threads * 4:
                        done, pending = cf.wait(pending, return_when=cf.FIRST_COMPLETED)
                cf.wait(pending)
            self.s["state"] = "cancelled" if self.cancel else "done"
        except Exception as e:
            log.exception("scan job")
            self.s.update(state="error", error=str(e))
        self.s["finished"] = time.time()
        self.s["current"] = ""
        store.save_scan(self.s)
        store.bump("scans")
        msg = "%s scan %s: %d files, %d threats, %d alerts" % (
            self.kind.title(), self.s["state"], self.s["scanned"], self.s["threats"], self.s["alerts"])
        store.add_event("scan", "critical" if self.s["threats"] else "info", msg, self.s["path"], "scan",
                        {"scan_id": self.id})
        if self.s["state"] == "error":
            actions.notify("%s scan failed" % self.kind.title(), self.s.get("error", ""), "scans", "warning")
        else:
            found = self.s["threats"] + self.s["alerts"]
            verdict = ("%d threat(s) found and handled" % self.s["threats"] if self.s["threats"] else
                       "%d suspicious file(s) - review in nAV" % self.s["alerts"] if self.s["alerts"] else
                       "No threats found")
            took = self.s["finished"] - self.s.get("started", self.s["finished"])
            actions.notify("%s scan %s" % (self.kind.title(), "cancelled" if self.s["state"] == "cancelled" else "complete"),
                           "%s\n%s files checked in %s" % (verdict, format(self.s["scanned"], ","),
                                                            "%dm %ds" % divmod(int(took), 60)),
                           "scans", "critical" if self.s["threats"] else "warning" if found else "info")


class Jobs:
    def __init__(self, pool, rt, on_db_updated):
        self.pool, self.rt, self.on_db_updated = pool, rt, on_db_updated
        self.current = None
        self.update_state = {"running": False, "log": [], "last": updater.read_status()}
        self.lock = threading.Lock()
        threading.Thread(target=self._scheduler, daemon=True, name="scheduler").start()

    # ---- scans
    def start_scan(self, kind, paths=None, opts=None, background=False):
        with self.lock:
            if self.current and self.current.s["state"] == "running":
                raise RuntimeError("A scan is already running")
            if kind == "quick":
                paths = [p for p in config.load()["schedule"]["quick_scan_paths"] if p and os.path.exists(p)]
            elif kind == "full":
                paths = fixed_drives()
            paths = [p for p in (paths or []) if os.path.exists(p)]
            if not paths:
                raise RuntimeError("Nothing to scan (path not found)")
            job = ScanJob(kind, paths, self.pool, self.rt, opts, background)
            self.current = job
        threading.Thread(target=job.run, daemon=True, name="scan-" + job.id).start()
        return job.s

    def stop_scan(self):
        if self.current:
            self.current.cancel = True

    def progress(self):
        if not self.current:
            return None
        s = dict(self.current.s)
        s["findings"] = s["findings"][-25:]
        return s

    # ---- updates
    def run_update(self):
        with self.lock:
            if self.update_state["running"]:
                return False
            self.update_state.update(running=True, log=[], started=time.time())

        def work():
            try:
                before = ((updater.read_status() or {}).get("stats") or {}).get("total", 0)
                st = updater.update(lambda m: self.update_state["log"].append(m))
                self.update_state["last"] = st
                self.on_db_updated()
                total = st["stats"]["total"]
                store.add_event("update", "info", "Signatures updated: %s signatures" % format(total, ","),
                                "", "updater", {"sources": st["sources"], "yara_dropped": st.get("yara_dropped_count")})
                delta = total - before
                store.add_notification("updates", "info", "Signatures updated",
                               "%s signatures%s" % (format(total, ","), (" (%+d)" % delta) if before and delta else ""),
                               )
            except Exception as e:
                log.exception("update failed")
                self.update_state["error"] = str(e)
                store.add_event("error", "warning", "Signature update failed: %s" % e, "", "updater")
                actions.notify("Signature update failed", str(e)[:200], "updates", "warning")
            finally:
                self.update_state["running"] = False
        threading.Thread(target=work, daemon=True, name="updater").start()
        return True

    # ---- scheduler
    def _scheduler(self):
        time.sleep(90)    # let the machine settle after logon
        while True:
            try:
                self._tick()
            except Exception:
                log.exception("scheduler")
            time.sleep(30)

    def _due(self, key, hhmm, period_s, day=None):
        """True if the slot hh:mm (optionally weekday) has passed since the last run."""
        if not hhmm:
            return False
        last = float(self._state().get(key, 0))
        now = time.localtime()
        h, m = (int(x) for x in hhmm.split(":"))
        slot = time.mktime((now.tm_year, now.tm_mon, now.tm_mday, h, m, 0, 0, 0, -1))
        if day:
            delta = (now.tm_wday - DAYS.index(day)) % 7
            slot -= delta * 86400
        if slot > time.time():
            slot -= period_s
        return last < slot

    def _state(self):
        import json
        p = config.DATA_DIR / "schedule-state.json"
        try:
            return json.loads(p.read_text())
        except Exception:
            return {}

    def _mark(self, key):
        import json
        st = self._state()
        st[key] = time.time()
        (config.DATA_DIR / "schedule-state.json").write_text(json.dumps(st))

    def _tick(self):
        sch = config.load()["schedule"]
        if not self._state():
            # First run ever: don't "catch up" on scans that were never scheduled before.
            # Signatures are still updated right away (update key left unset).
            self._mark("full")
            self._mark("quick")
        hours = float(sch.get("update_every_hours") or 0)
        if hours and time.time() - float(self._state().get("update", 0)) > hours * 3600:
            self._mark("update")
            self.run_update()
        if not config.load()["modules"]["malware"].get("enabled", True):
            return
        busy = self.current and self.current.s["state"] == "running"
        if not busy and self._due("full", sch.get("full_scan_time"), 7 * 86400, sch.get("full_scan_day") or "sun"):
            self._mark("full")
            self._mark("quick")
            self.start_scan("full", background=True)
        elif not busy and self._due("quick", sch.get("quick_scan_time"), 86400):
            self._mark("quick")
            self.start_scan("quick", background=True)


def fixed_drives():
    out = []
    mask = win32api.GetLogicalDrives()
    for i, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << i):
            root = letter + ":\\"
            if win32file.GetDriveType(root) == win32con.DRIVE_FIXED:
                out.append(root)
    return out
