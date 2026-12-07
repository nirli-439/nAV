r"""Software & Updates - patch management and vulnerability (CVE) monitoring.

1. Inventory: every installed program (Windows "Apps & features" registry, machine + user).
2. Updates: winget (Windows Package Manager) finds newer versions and installs them -
   one app, all security-relevant apps, or everything; optionally automatically.
3. Vulnerabilities: each program is matched to its CPE product name in the NIST National
   Vulnerability Database, then the NVD is asked which published CVEs affect the installed
   version (version ranges are evaluated by the NVD). CVEs on CISA's Known Exploited
   Vulnerabilities list are flagged as actively exploited.
Only program names and versions are sent to NVD (public API); no personal data.
"""
import collections
import json
import logging
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import winreg

import actions
from modules import Module, module_dir, run

log = logging.getLogger("patch")
NVD = "https://services.nvd.nist.gov/rest/json/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = {"User-Agent": "nAV-patch/0.5"}
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
NOISE = re.compile(r"\((x64|x86|64-bit|32-bit|amd64|arm64|[a-z]{2}-[a-z]{2}|remove only|user|machine)[^)]*\)|"
                   r"\b(x64|x86|64-bit|32-bit|amd64|arm64|version|v?\d+(\.\d+)+[a-z0-9.-]*|build \d+)\b", re.I)
TOK = re.compile(r"[a-z0-9+#]+")
RISK_ORDER = ["none", "low", "medium", "high", "critical"]
GUID = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
MSI_CMD = re.compile(r'(?i)^\s*"?(?:[a-z]:\\[^"]*\\)?msiexec(?:\.exe)?"?\s+/[ix]\s*(\{[0-9a-f-]{36}\})')
PRIVATE = ("uninst", "quiet", "msi", "no_remove")


def can_uninstall(app):
    return bool(app.get("uninst") or app.get("quiet") or app.get("msi")) and not app.get("no_remove") \
        and not is_self(app)


def is_self(app):
    return app.get("name", "").lower().startswith("nav ") or app.get("name", "") == "nAV" or \
        "\\program files\\nav" in (app.get("location") or "").lower()


def uninstall_command(app):
    """How to remove a program: MSI product code (msiexec /x, progress bar only), else the
    vendor's silent uninstall command, else the vendor's normal uninstaller (it may ask questions)."""
    m = MSI_CMD.match(app.get("uninst") or "")
    code = app.get("msi") or (m.group(1) if m else "")
    if code:
        return ["msiexec.exe", "/x", code, "/passive", "/norestart"], "msi"
    for s in (app.get("quiet"), app.get("uninst")):
        if s and re.match(r"(?i)^\s*winget(\.exe)?\s+uninstall\s", s):       # portable winget packages
            return [winget_exe()] + s.split()[1:] + ["--silent", "--disable-interactivity",
                                                      "--accept-source-agreements"], "silent"
    if app.get("quiet"):
        return app["quiet"], "silent"
    return app.get("uninst"), "interactive"


def _tokens(s):
    return [t for t in TOK.findall((s or "").lower()) if t not in ("the", "for", "and", "inc", "llc", "ltd",
                                                                   "corporation", "corp", "co", "gmbh", "software")]


def clean_name(name):
    n = NOISE.sub(" ", name or "")
    n = re.sub(r"\s+-\s*$|\s{2,}", " ", n).strip(" -_")
    return n


def vtuple(v):
    parts = re.findall(r"\d+|[a-z]+", (v or "").lower())
    return tuple((0, int(p)) if p.isdigit() else (-1, p) for p in parts)


def vcmp(a, b):
    ta, tb = vtuple(a), vtuple(b)
    n = max(len(ta), len(tb))
    ta += ((0, 0),) * (n - len(ta))
    tb += ((0, 0),) * (n - len(tb))
    return (ta > tb) - (ta < tb)


def affects(cve, cpe, version):
    """True when one of the CVE's *vulnerable* CPE match criteria is our product and covers our version.
    (NVD's virtualMatchString also returns CVEs where the product is only a platform - "runs on".)"""
    pre = cpe + ":"
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                crit = m.get("criteria", "")
                if not m.get("vulnerable") or not crit.startswith(pre):
                    continue
                cv = crit.split(":")[5] if len(crit.split(":")) > 5 else "*"
                if cv not in ("*", "-") and not any(k in m for k in ("versionStartIncluding", "versionStartExcluding",
                                                                     "versionEndIncluding", "versionEndExcluding")):
                    if vcmp(cv, version) == 0:
                        return True
                    continue
                if "versionStartIncluding" in m and vcmp(version, m["versionStartIncluding"]) < 0:
                    continue
                if "versionStartExcluding" in m and vcmp(version, m["versionStartExcluding"]) <= 0:
                    continue
                if "versionEndIncluding" in m and vcmp(version, m["versionEndIncluding"]) > 0:
                    continue
                if "versionEndExcluding" in m and vcmp(version, m["versionEndExcluding"]) >= 0:
                    continue
                if cv in ("*", "-") and not any(k in m for k in ("versionStartIncluding", "versionStartExcluding",
                                                                 "versionEndIncluding", "versionEndExcluding")):
                    continue            # "all versions" with no range: too vague to count
                return True
    return False


def best_version(app):
    """Registry versions are sometimes internal builds (Python 3.13.4 -> 3.13.4150.0); prefer the
    version in the display name when it agrees on major.minor."""
    ver = re.sub(r"^[a-z]+\s+", "", (app.get("version") or "").strip(), flags=re.I).split(" ")[0]
    m = re.search(r"\b(\d+\.\d+(?:\.\d+)*)\b", app.get("name", ""))
    if m and ver.split(".")[:2] == m.group(1).split(".")[:2]:
        return m.group(1)
    return ver


def risk_of(score, kev):
    if kev or score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def inventory():
    seen, out = set(), []
    hives = [(winreg.HKEY_LOCAL_MACHINE, UNINSTALL, winreg.KEY_WOW64_64KEY, "machine"),
             (winreg.HKEY_LOCAL_MACHINE, UNINSTALL, winreg.KEY_WOW64_32KEY, "machine (32-bit)"),
             (winreg.HKEY_CURRENT_USER, UNINSTALL, 0, "user")]
    for hive, path, view, scope in hives:
        try:
            root = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        v = {}
                        j = 0
                        while True:
                            try:
                                n, val, _ = winreg.EnumValue(k, j)
                            except OSError:
                                break
                            j += 1
                            v[n] = val
                except OSError:
                    continue
                name = str(v.get("DisplayName") or "").strip()
                if not name or v.get("SystemComponent") == 1 or v.get("ParentKeyName") or \
                        str(v.get("ReleaseType", "")).lower() in ("update", "hotfix", "security update"):
                    continue
                ver = str(v.get("DisplayVersion") or "").strip()
                key = (name.lower(), ver)
                if key in seen:
                    continue
                seen.add(key)
                d = str(v.get("InstallDate") or "")
                msi = sub if v.get("WindowsInstaller") == 1 and GUID.fullmatch(sub) else ""
                out.append({"name": name, "version": ver, "publisher": str(v.get("Publisher") or "").strip(),
                            "installed": "%s-%s-%s" % (d[:4], d[4:6], d[6:8]) if re.fullmatch(r"\d{8}", d) else "",
                            "location": str(v.get("InstallLocation") or "").strip(), "scope": scope,
                            "uninst": str(v.get("UninstallString") or "").strip(),
                            "quiet": str(v.get("QuietUninstallString") or "").strip(), "msi": msi,
                            "no_remove": v.get("NoRemove") == 1})
    out.sort(key=lambda a: a["name"].lower())
    return out


def winget_exe():
    for p in (os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe"), "winget"):
        if p == "winget" or os.path.exists(p):
            return p
    return "winget"


def parse_winget_table(text):
    rows, cols = [], None
    for raw in text.splitlines():
        line = raw.split("\r")[-1].rstrip()
        m = re.match(r"^(Name\s+)(Id\s+)(Version\s+)(Available\s+)(Source)?", line)
        if m:
            starts = [m.start(g) for g in range(1, 6) if m.group(g) is not None]
            cols = starts
            continue
        if cols is None or not line.strip() or set(line.strip()) <= {"-"}:
            continue
        if re.match(r"^\d+ (upgrades?|packages?) ", line) or line.startswith(("The following", "No installed")):
            cols = None if line.startswith("The following") else cols
            continue
        if len(line) < cols[3]:
            continue
        f = [line[cols[i]:cols[i + 1] if i + 1 < len(cols) else None].strip() for i in range(len(cols))]
        if len(f) >= 4 and f[1] and f[3]:
            rows.append({"name": f[0].rstrip("…").strip(), "id": f[1].rstrip("…"), "version": f[2],
                         "available": f[3], "source": f[4] if len(f) > 4 else ""})
    return rows


class PatchManagement(Module):
    notify_category = "updates"
    id = "patch"
    name = "Software & Updates"
    summary = ("Lists every installed program, finds updates with winget and installs them, and checks "
               "each program's version against the NIST vulnerability database (CVE) and CISA's "
               "actively-exploited list - so you know which outdated app is a real risk.")

    def __init__(self, agent):
        super().__init__(agent)
        self.dir = module_dir("patch")
        self.stop_ev = threading.Event()
        self.stage = ""
        self.progress = [0, 0]
        self.jobs = {}                 # winget id -> {state, t, output}
        self.ujobs = {}                # program name (lower) -> uninstall job
        self.state = self._load("state.json", {"apps": [], "updates": [], "vulns": {}, "checked": 0,
                                               "winget_checked": 0, "notified": []})
        self.cpe = self._load("cpe-map.json", {})
        self.kev = set(self._load("kev.json", {}).get("ids", []))
        self._nvd_last = 0
        self._wake = threading.Event()
        self.check_lock = threading.Lock()

    # ---- persistence
    def _load(self, name, default):
        try:
            return json.loads((self.dir / name).read_text(encoding="utf-8"))
        except Exception:
            return default

    def _save(self, name, obj):
        tmp = self.dir / (name + ".tmp")
        tmp.write_text(json.dumps(obj), encoding="utf-8")
        tmp.replace(self.dir / name)

    # ---- network
    def _get(self, url, timeout=60, nvd=False):
        if nvd:
            key = (self.cfg().get("nvd_api_key") or "").strip()
            gap = 0.8 if key else 6.5           # NVD public rate limits: 5 / 30 s without a key, 50 with
            wait = self._nvd_last + gap - time.time()
            if wait > 0 and self.stop_ev.wait(wait):
                raise RuntimeError("stopped")
            self._nvd_last = time.time()
        hdr = dict(UA)
        if nvd and (self.cfg().get("nvd_api_key") or "").strip():
            hdr["apiKey"] = self.cfg()["nvd_api_key"].strip()
        for attempt in range(3):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=timeout) as r:
                    return json.loads(r.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as e:
                if e.code in (403, 429, 503) and attempt < 2:
                    self.stop_ev.wait(30)
                    continue
                if e.code == 404:
                    return {}
                raise

    def _kev(self):
        p = self.dir / "kev.json"
        if p.exists() and time.time() - p.stat().st_mtime < 86400 and self.kev:
            return
        try:
            d = self._get(KEV_URL, timeout=120)
            ids = [v["cveID"] for v in d.get("vulnerabilities", [])]
            self._save("kev.json", {"ids": ids})
            self.kev = set(ids)
        except Exception as e:
            log.warning("KEV download: %s", e)

    # ---- CPE matching
    def _find_cpe(self, app):
        name = clean_name(app["name"])
        ntok = _tokens(name)
        if not ntok:
            return None
        ptok_pub = set(_tokens(app.get("publisher", "")))
        queries = [" ".join(ntok[:4])]
        if len(ntok) > 2:
            queries.append(" ".join(ntok[:2]))
        best, best_score = None, 0.0
        for q in queries:
            d = self._get(NVD + "cpes/2.0?" + urllib.parse.urlencode({"keywordSearch": q, "resultsPerPage": 200}),
                          nvd=True) or {}
            cands = {}
            for p in d.get("products", []):
                parts = p["cpe"]["cpeName"].split(":")
                if len(parts) > 5 and parts[2] == "a":
                    cands[(parts[3], parts[4])] = 1
            for vendor, product in cands:
                pt = set(_tokens(product.replace("\\", "")))
                vt = set(_tokens(vendor.replace("\\", "")))
                if not pt or not pt <= (set(ntok) | vt):
                    continue
                cover = len(set(ntok) & (pt | vt)) / len(set(ntok))
                score = cover + (0.3 if vt & (ptok_pub | set(ntok)) else 0) - 0.02 * len(pt ^ set(ntok))
                if score > best_score:
                    best, best_score = "cpe:2.3:a:%s:%s" % (vendor, product), score
            if best and best_score >= 0.8:
                break
        return best if best_score >= 0.6 else None

    def _vulns_for(self, cpe, version):
        ver = version
        if not ver:
            return []
        out, start = [], 0
        while True:
            d = self._get(NVD + "cves/2.0?" + urllib.parse.urlencode(
                {"virtualMatchString": "%s:%s" % (cpe, ver), "resultsPerPage": 200, "startIndex": start}),
                nvd=True) or {}
            for v in d.get("vulnerabilities", []):
                c = v["cve"]
                if c.get("vulnStatus") == "Rejected" or not affects(c, cpe, ver):
                    continue
                score, sev = 0.0, ""
                m = c.get("metrics", {})
                for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if m.get(k):
                        cd = m[k][0]["cvssData"]
                        score, sev = float(cd.get("baseScore", 0)), cd.get("baseSeverity") or m[k][0].get("baseSeverity", "")
                        break
                desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
                out.append({"id": c["id"], "score": score, "severity": sev, "published": c.get("published", "")[:10],
                            "kev": c["id"] in self.kev, "summary": desc[:400]})
            start += d.get("resultsPerPage", 0) or 200
            if start >= d.get("totalResults", 0) or not d.get("vulnerabilities"):
                break
        out.sort(key=lambda x: (not x["kev"], -x["score"]))
        return out

    # ---- checks
    def check_updates(self):
        self.stage = "checking for updates (winget)"
        try:
            r = run([winget_exe(), "upgrade", "--include-unknown", "--accept-source-agreements",
                     "--disable-interactivity"], timeout=300)
            ups = parse_winget_table(r.stdout)
            self.state["updates"] = ups
            self.state["winget_checked"] = time.time()
            self.state["winget_error"] = "" if ups or r.returncode in (0, -1978335212) else \
                (r.stdout or r.stderr).strip()[-300:]
        except Exception as e:
            self.state["winget_error"] = str(e)
        self._save("state.json", self.state)

    def check_all(self, cves=True):
        with self.check_lock:
            try:
                self.stage = "reading installed programs"
                self.state["apps"] = inventory()
                self._save("state.json", self.state)
                self.check_updates()
                if cves:
                    self._check_cves()
                self.state["checked"] = time.time()
                self._save("state.json", self.state)
                self._after_check()
            finally:
                self.stage = ""
                self.progress = [0, 0]

    def _check_cves(self):
        self.stage = "downloading CISA known-exploited list"
        self._kev()
        ignore = {x.lower() for x in self.cfg().get("ignore", [])}
        apps = [a for a in self.state["apps"] if a["version"] and a["name"].lower() not in ignore]
        vulns = self.state.setdefault("vulns", {})
        self.progress = [0, len(apps)]
        for a in apps:
            if self.stop_ev.is_set():
                return
            self.progress[0] += 1
            self.stage = "checking vulnerabilities: " + a["name"]
            key = a["name"].lower()
            try:
                cm = self.cpe.get(key)
                if cm is None or (not cm.get("cpe") and time.time() - cm.get("t", 0) > 30 * 86400):
                    cm = {"cpe": self._find_cpe(a), "t": time.time()}
                    self.cpe[key] = cm
                    self._save("cpe-map.json", self.cpe)
                if not cm.get("cpe"):
                    vulns[key] = {"cpe": None, "version": a["version"], "cves": [], "t": time.time()}
                    continue
                old = vulns.get(key) or {}
                if old.get("version") == a["version"] and old.get("cpe") == cm["cpe"] and \
                        time.time() - old.get("t", 0) < 20 * 3600:
                    continue
                cves = self._vulns_for(cm["cpe"], best_version(a))
                vulns[key] = {"cpe": cm["cpe"], "version": a["version"], "cves": cves, "t": time.time()}
            except Exception as e:
                if str(e) == "stopped":
                    return
                log.warning("cve check %s: %s", a["name"], e)
                vulns.setdefault(key, {})["error"] = str(e)[:200]
            if self.progress[0] % 5 == 0:
                self._save("state.json", self.state)
        live = {a["name"].lower() for a in self.state["apps"]}
        for k in [k for k in vulns if k not in live]:
            del vulns[k]

    # ---- results
    def _match_update(self, app, ups):
        n = app["name"].lower()
        for u in ups:
            un = u["name"].lower()
            if un and (un == n or n.startswith(un) or un.startswith(n)):
                return u
        return None

    def rows(self):
        ups = self.state.get("updates", [])
        vulns = self.state.get("vulns", {})
        ignore = {x.lower() for x in self.cfg().get("ignore", [])}
        out = []
        for a in self.state.get("apps", []):
            v = vulns.get(a["name"].lower()) or {}
            cves = v.get("cves", []) if v.get("version") == a["version"] else []
            top = max((c["score"] for c in cves), default=0.0)
            kev = any(c["kev"] for c in cves)
            u = self._match_update(a, ups)
            out.append(dict({k: x for k, x in a.items() if k not in PRIVATE},
                            can_uninstall=can_uninstall(a), ujob=self.ujobs.get(a["name"].lower()),
                            update=u["available"] if u else "", winget_id=u["id"] if u else "",
                            cve_count=len(cves), max_score=top, kev=kev, risk=risk_of(top, kev),
                            cpe=v.get("cpe"), cve_checked=v.get("t", 0), ignored=a["name"].lower() in ignore,
                            job=self.jobs.get(u["id"]) if u else None))
        return out

    def _after_check(self):
        rows = self.rows()
        notified = set(self.state.get("notified", []))
        new = []
        for r in rows:
            if r["ignored"] or r["risk"] not in ("high", "critical"):
                continue
            v = self.state["vulns"].get(r["name"].lower(), {})
            fresh = [c["id"] for c in v.get("cves", []) if c["score"] >= 7 or c["kev"]]
            tag = r["name"].lower() + "|" + r["version"]
            if tag not in notified and fresh:
                notified.add(tag)
                new.append(r)
        self.state["notified"] = sorted(notified)[-2000:]
        self._save("state.json", self.state)
        if new and self.cfg().get("notify", True):
            names = ", ".join("%s %s" % (r["name"], r["version"]) for r in new[:4])
            self.event("patch", "warning", "%d program(s) have known vulnerabilities: %s%s" %
                       (len(new), names, " ..." if len(new) > 4 else ""), "", {}, notify=True)
        mode = self.cfg().get("auto_update", "off")
        if mode in ("security", "all"):
            todo = [r for r in rows if r["winget_id"] and not r["ignored"] and
                    (mode == "all" or r["risk"] in ("high", "critical"))]
            for r in todo:
                self._update(r["winget_id"], r["name"], auto=True)

    # ---- updating
    def _update(self, wid, name, auto=False):
        self.jobs[wid] = {"state": "updating", "t": time.time(), "output": ""}
        try:
            r = run([winget_exe(), "upgrade", "--id", wid, "--exact", "--silent", "--accept-package-agreements",
                     "--accept-source-agreements", "--disable-interactivity"], timeout=1800)
            ok = r.returncode == 0
            tail = "\n".join(l for l in (r.stdout or "").splitlines() if l.strip() and not set(l.strip()) <= set("-\\|/ ") and "█" not in l)[-600:]
            self.jobs[wid] = {"state": "done" if ok else "failed", "t": time.time(), "output": tail}
            self.event("patch", "info" if ok else "warning",
                       ("Updated " if ok else "Update failed: ") + name + (" (automatic)" if auto else ""),
                       "", {"id": wid, "output": tail[-300:]}, notify=self.cfg().get("notify", True))
        except Exception as e:
            self.jobs[wid] = {"state": "failed", "t": time.time(), "output": str(e)}
        return self.jobs[wid]

    def _uninstall(self, app):
        key = app["name"].lower()
        cmd, kind = uninstall_command(app)
        self.ujobs[key] = {"state": "removing", "t": time.time(), "kind": kind, "output": ""}
        log.info("uninstall %s (%s): %s", app["name"], kind, cmd)
        try:
            p = subprocess.Popen(cmd, close_fds=True)     # visible: the vendor uninstaller may ask questions
            try:
                rc = p.wait(timeout=3600)
            except subprocess.TimeoutExpired:
                rc = None
            # many uninstallers copy themselves to %TEMP% and exit at once - wait until the entry disappears
            gone = False
            for _ in range(240):
                still = [a for a in inventory() if a["name"].lower() == key and a["version"] == app["version"]]
                if not still:
                    gone = True
                    break
                if rc is not None and rc not in (0, 3010, 1641) and kind == "msi":
                    break
                if self.stop_ev.wait(5):
                    break
            if gone:
                st, msg = "done", "Removed " + app["name"]
            else:
                st, msg = "failed", "%s was not removed (cancelled or failed%s)" % (
                    app["name"], ", exit code %s" % rc if rc not in (None, 0) else "")
        except Exception as e:
            st, msg = "failed", "%s: could not start the uninstaller: %s" % (app["name"], e)
        self.ujobs[key] = {"state": st, "t": time.time(), "kind": kind, "output": msg}
        self.event("patch", "info" if st == "done" else "warning", msg, "", {"version": app["version"]},
                   notify=self.cfg().get("notify", True))
        try:
            self.state["apps"] = inventory()
            self._save("state.json", self.state)
        except Exception:
            log.exception("inventory after uninstall")

    def _update_many(self, items):
        for wid, name in items:
            if self.stop_ev.is_set():
                break
            self._update(wid, name)
        self._refresh_after_update()

    def _refresh_after_update(self):
        try:
            self.state["apps"] = inventory()
            self.check_updates()
        finally:
            self.stage = ""

    # ---- lifecycle
    def _loop(self):
        self.stop_ev.wait(20)            # let the agent finish starting
        while not self.stop_ev.is_set():
            hrs = float(self.cfg().get("check_every_hours", 24) or 24)
            if time.time() - self.state.get("checked", 0) > hrs * 3600:
                try:
                    self.check_all()
                except Exception:
                    log.exception("patch check")
            self._wake.wait(600)
            self._wake.clear()

    def start(self):
        self.stop_ev.clear()
        try:
            self.state["apps"] = inventory()       # fast (registry only); picks up uninstall info
        except Exception:
            log.exception("inventory")
        threading.Thread(target=self._loop, daemon=True, name="patch").start()

    def stop(self):
        self.stop_ev.set()
        self._wake.set()

    def on_settings(self):
        self._wake.set()

    def status(self):
        rows = self.rows()
        c = collections.Counter(r["risk"] for r in rows if not r["ignored"])
        return {"apps": len(rows), "updates": sum(1 for r in rows if r["winget_id"]),
                "updates_total": len(self.state.get("updates", [])),
                "vulnerable": sum(1 for r in rows if r["cve_count"] and not r["ignored"]),
                "risk": dict(c), "kev": sum(1 for r in rows if r["kev"] and not r["ignored"]),
                "checked": self.state.get("checked", 0), "winget_checked": self.state.get("winget_checked", 0),
                "winget_error": self.state.get("winget_error", ""), "stage": self.stage,
                "progress": self.progress, "updating": [k for k, j in self.jobs.items() if j["state"] == "updating"]}

    def action(self, name, args):
        if name == "list":
            rows = self.rows()
            ups = self.state.get("updates", [])
            matched = {r["winget_id"] for r in rows if r["winget_id"]}
            extra = [dict(name=u["name"], version=u["version"], publisher="", update=u["available"],
                          winget_id=u["id"], cve_count=0, max_score=0, kev=False, risk="none", scope="winget",
                          ignored=False, job=self.jobs.get(u["id"]))
                     for u in ups if u["id"] not in matched]
            return {"rows": rows + extra, "status": self.status()}
        if name == "cves":
            v = self.state.get("vulns", {}).get((args.get("name") or "").lower()) or {}
            return {"cpe": v.get("cpe"), "cves": v.get("cves", []), "checked": v.get("t", 0)}
        if name == "check":
            if self.stage:
                return {"ok": False, "error": "a check is already running"}
            threading.Thread(target=self.check_all, kwargs={"cves": args.get("cves", True)}, daemon=True).start()
            return {"ok": True}
        if name == "update":
            wid = args.get("id", "")
            if not re.fullmatch(r"[\w.+-]+", wid):
                raise ValueError("bad package id")
            if (self.jobs.get(wid) or {}).get("state") == "updating":
                return {"ok": False, "error": "already updating"}
            self.jobs[wid] = {"state": "updating", "t": time.time(), "output": ""}

            def work():
                self._update(wid, args.get("name") or wid)
                self._refresh_after_update()
            threading.Thread(target=work, daemon=True).start()
            return {"ok": True}
        if name == "update_all":
            rows = self.rows()
            todo = [(r["winget_id"], r["name"]) for r in rows if r["winget_id"] and not r["ignored"] and
                    (not args.get("security_only") or r["risk"] in ("high", "critical", "medium"))]
            if not args.get("security_only"):
                have = {w for w, _ in todo}
                todo += [(u["id"], u["name"]) for u in self.state.get("updates", []) if u["id"] not in have]
            for wid, _ in todo:
                self.jobs[wid] = {"state": "updating", "t": time.time(), "output": ""}
            threading.Thread(target=self._update_many, args=(todo,), daemon=True).start()
            return {"ok": True, "count": len(todo)}
        if name == "uninstall":
            n, ver = (args.get("name") or "").strip(), (args.get("version") or "").strip()
            # the command always comes from the registry, never from the request
            app = next((a for a in inventory() if a["name"] == n and a["version"] == ver), None)
            if not app:
                return {"ok": False, "error": "program not found - it may already be removed"}
            if not can_uninstall(app):
                return {"ok": False, "error": "this program cannot be removed from here"}
            if (self.ujobs.get(n.lower()) or {}).get("state") == "removing":
                return {"ok": False, "error": "already removing"}
            self.ujobs[n.lower()] = {"state": "removing", "t": time.time(), "kind": "", "output": ""}
            threading.Thread(target=self._uninstall, args=(app,), daemon=True, name="uninstall").start()
            return {"ok": True, "kind": uninstall_command(app)[1]}
        if name in ("ignore", "unignore"):
            n = (args.get("name") or "").strip()
            lst = [x for x in self.cfg().get("ignore", []) if x.lower() != n.lower()]
            if name == "ignore" and n:
                lst.append(n)
            self.save_cfg({"ignore": lst})
            return {"ok": True}
        return super().action(name, args)
