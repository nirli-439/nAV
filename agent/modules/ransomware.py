r"""Ransomware Protection.

* Decoy ("canary") files are planted (hidden) in your important folders. Nothing
  legitimate ever touches them; if one is modified, renamed or deleted, the process
  writing the most data right now is suspended immediately.
* Mass-encryption detection: many files in protected folders suddenly rewritten with
  random-looking content / renamed to a new extension also triggers the response.
* Commands ransomware runs to stop you recovering (delete shadow copies, disable Windows
  recovery, delete backups, clear event logs) are blocked.
* Automatic snapshots (Volume Shadow Copies) of your drive, so files can be recovered
  even if something gets through.
Suspended programs can be killed, resumed, or trusted from the dashboard.
"""
import collections
import ctypes
import json
import logging
import math
import os
import re
import threading
import time

import psutil
import pywintypes
import win32con
import win32file

import actions
import config
from modules import Module, module_dir, ps, ps_json, run

log = logging.getLogger("ransomware")
HOME = config.HOME
CANARY_NAMES = ["!nAV Shield - do not modify.docx", "~nAV Shield - do not modify.xlsx"]
LOW_ENTROPY_EXT = {".txt", ".csv", ".rtf", ".doc", ".xls", ".ppt", ".html", ".htm", ".xml", ".json", ".md",
                   ".svg", ".bmp", ".sql", ".ini", ".log", ".py", ".js", ".cs", ".java", ".c", ".cpp", ".h"}
MAGIC = {".docx": b"PK", ".xlsx": b"PK", ".pptx": b"PK", ".zip": b"PK", ".odt": b"PK", ".ods": b"PK",
         ".pdf": b"%PDF", ".png": b"\x89PNG", ".jpg": b"\xff\xd8", ".jpeg": b"\xff\xd8", ".gif": b"GIF8",
         ".mp3": b"ID3", ".7z": b"7z\xbc\xaf", ".rar": b"Rar!"}
KNOWN_EXT = LOW_ENTROPY_EXT | set(MAGIC) | {".mp4", ".mov", ".avi", ".mkv", ".wav", ".psd", ".heic", ".tmp",
                                            ".bak", ".exe", ".dll", ".msi", ".lnk", ".ini", ".crdownload",
                                            ".part", ".partial", ".download", ".~tmp"}
CMD_RULES = [
    ("vssadmin.exe", re.compile(r"delete\s+shadows|resize\s+shadowstorage", re.I), "delete shadow copies"),
    ("wmic.exe", re.compile(r"shadowcopy.*delete", re.I), "delete shadow copies"),
    ("powershell.exe", re.compile(r"win32_shadowcopy.*(delete|remove)|(remove-ciminstance|\.delete\(\)).*shadow", re.I),
     "delete shadow copies"),
    ("pwsh.exe", re.compile(r"win32_shadowcopy.*(delete|remove)", re.I), "delete shadow copies"),
    ("bcdedit.exe", re.compile(r"recoveryenabled\s+(no|off)|bootstatuspolicy\s+ignoreallfailures", re.I),
     "disable Windows recovery"),
    ("wbadmin.exe", re.compile(r"delete\s+(catalog|systemstatebackup|backup)", re.I), "delete backups"),
    ("wevtutil.exe", re.compile(r"\b(cl|clear-log)\b", re.I), "clear event logs"),
    ("diskshadow.exe", re.compile(r"delete\s+shadows", re.I), "delete shadow copies"),
]
TRUSTED_WRITERS = {"system", "registry", "memory compression", "searchindexer.exe", "msmpeng.exe",
                   "onedrive.exe", "dropbox.exe", "googledrivefs.exe", "backgroundtaskhost.exe",
                   "svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe"}
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe",
                "rundll32.exe", "python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe"}


def entropy(b):
    if not b:
        return 0.0
    c = collections.Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def default_folders():
    out = []
    for sub in ("Documents", "Desktop", "Pictures", "Music", "Videos", "OneDrive"):
        p = HOME / sub
        if p.exists():
            out.append(str(p))
    return out


_k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class FolderWatch(threading.Thread):
    def __init__(self, root, sink):
        super().__init__(daemon=True, name="rw-watch:" + root)
        self.root, self.sink, self.running, self.h = root, sink, True, None
        self.tid = None

    def run(self):
        self.tid = threading.get_native_id()
        try:
            self.h = win32file.CreateFile(self.root, 0x0001, win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE |
                                          win32con.FILE_SHARE_DELETE, None, win32con.OPEN_EXISTING,
                                          win32con.FILE_FLAG_BACKUP_SEMANTICS, None)
        except pywintypes.error as e:
            log.warning("cannot watch %s: %s", self.root, e)
            return
        flags = (win32con.FILE_NOTIFY_CHANGE_FILE_NAME | win32con.FILE_NOTIFY_CHANGE_LAST_WRITE |
                 win32con.FILE_NOTIFY_CHANGE_SIZE)
        while self.running:
            try:
                changes = win32file.ReadDirectoryChangesW(self.h, 1 << 16, True, flags, None, None)
            except pywintypes.error:
                break
            try:
                self.sink(self.root, changes)
            except Exception:
                log.exception("ransomware sink")

    def stop(self):
        self.running = False
        if self.tid and self.is_alive():
            th = _k32.OpenThread(0x0001, False, self.tid)        # THREAD_TERMINATE (needed for CancelSynchronousIo)
            if th:
                _k32.CancelSynchronousIo(ctypes.c_void_p(th))
                _k32.CloseHandle(ctypes.c_void_p(th))
            self.join(2)
        try:
            if self.h:
                self.h.Close()
        except Exception:
            pass


class RansomwareProtection(Module):
    notify_category = "threats"
    id = "ransomware"
    name = "Ransomware Protection"
    summary = ("Plants hidden decoy files in your important folders and watches for mass encryption; the "
               "responsible program is frozen instantly. Blocks commands that delete shadow copies and "
               "backups, and takes automatic snapshots of your drive so files can be recovered.")
    needs_admin = True
    software = [{"name": "Windows Volume Shadow Copy (built in)",
                 "about": "Used for the automatic recovery snapshots - nothing to install."}]

    def __init__(self, agent):
        super().__init__(agent)
        self.dir = module_dir("ransomware")
        self.watchers = []
        self.canaries = {}          # normcase path -> (size, mtime_ns)
        self.ignore_until = 0
        self.susp = collections.deque()     # timestamps of suspicious file events
        self.susp_files = collections.deque(maxlen=50)
        self.io_hist = collections.deque(maxlen=6)
        self.stop_ev = threading.Event()
        self.suspended = {}         # pid -> info
        self.incidents = []
        self.blocked_cmds = 0
        self.last_trigger = 0

    # ---------------------------------------------------------------- canaries
    def folders(self):
        return [f for f in (self.cfg().get("folders") or default_folders()) if os.path.isdir(f)]

    def plant(self):
        self.ignore_until = time.time() + 5
        body = ("Quarterly report draft\r\n" + "Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 300).encode()
        for folder in self.folders():
            for n in CANARY_NAMES:
                p = os.path.join(folder, n)
                try:
                    if not os.path.exists(p):
                        with open(p, "wb") as f:
                            f.write(body)
                    win32file.SetFileAttributesW(p, win32con.FILE_ATTRIBUTE_HIDDEN)
                    st = os.stat(p)
                    self.canaries[os.path.normcase(p)] = (st.st_size, st.st_mtime_ns)
                except OSError as e:
                    log.warning("canary %s: %s", p, e)

    def remove_canaries(self):
        self.ignore_until = time.time() + 5
        for p in list(self.canaries):
            try:
                win32file.SetFileAttributesW(p, win32con.FILE_ATTRIBUTE_NORMAL)
                os.remove(p)
            except OSError:
                pass
        self.canaries.clear()

    # ---------------------------------------------------------------- detection
    def sink(self, root, changes):
        now = time.time()
        if now < self.ignore_until:
            return
        prev_from = None
        for act, rel in changes:
            path = os.path.join(root, rel)
            key = os.path.normcase(path)
            if key in self.canaries:
                if act in (2, 4) or (act == 3 and self._canary_changed(key)):
                    self.trigger("Decoy file %s was %s" % (os.path.basename(path),
                                 {2: "deleted", 3: "modified", 4: "renamed"}.get(act, "touched")), path)
                continue
            if act == 4:
                prev_from = path
                continue
            if act == 5 and prev_from:
                old_ext = os.path.splitext(prev_from)[1].lower()
                new_ext = os.path.splitext(path)[1].lower()
                if old_ext in KNOWN_EXT and new_ext not in KNOWN_EXT and new_ext != old_ext and \
                        not new_ext.startswith((".tmp", ".~")):
                    self._suspicious(path, "renamed %s -> %s" % (old_ext or "(none)", new_ext))
                prev_from = None
                continue
            if act in (1, 3):
                self._check_content(path)

    def _canary_changed(self, key):
        try:
            st = os.stat(key)
            return (st.st_size, st.st_mtime_ns) != self.canaries[key]
        except OSError:
            return True

    def _check_content(self, path):
        ext = os.path.splitext(path)[1].lower()
        if ext not in LOW_ENTROPY_EXT and ext not in MAGIC:
            return
        try:
            h = win32file.CreateFile(path, win32con.GENERIC_READ, win32con.FILE_SHARE_READ |
                                     win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE, None,
                                     win32con.OPEN_EXISTING, 0, None)
            try:
                _, head = win32file.ReadFile(h, 4096)
            finally:
                h.Close()
        except pywintypes.error:
            return
        if len(head) < 256:
            return
        e = entropy(head)
        if ext in MAGIC:
            if not head.startswith(MAGIC[ext]) and e > 7.2:
                self._suspicious(path, "%s file no longer has a valid header (entropy %.1f)" % (ext, e))
        elif e > 7.5:
            self._suspicious(path, "%s file rewritten with random-looking data (entropy %.1f)" % (ext, e))

    def _suspicious(self, path, why):
        now = time.time()
        self.susp.append(now)
        self.susp_files.appendleft({"t": now, "path": path, "why": why})
        win = float(self.cfg().get("burst_window_s", 20))
        while self.susp and self.susp[0] < now - win:
            self.susp.popleft()
        if len(self.susp) >= int(self.cfg().get("burst_threshold", 10)):
            self.susp.clear()
            self.trigger("%d files encrypted/renamed within %ds (last: %s)" % (
                int(self.cfg().get("burst_threshold", 10)), win, why), path)

    # ---------------------------------------------------------------- response
    def _io_sampler(self):
        while not self.stop_ev.wait(2):
            self.io_hist.append((time.time(), self._io_snapshot()))

    @staticmethod
    def _io_snapshot():
        snap = {}
        for p in psutil.process_iter(["pid", "name"]):
            try:
                io = p.io_counters()
                snap[p.pid] = (io.write_bytes, io.write_count, p.info["name"])
            except (psutil.Error, OSError):
                pass
        return snap

    def _affected_bytes(self, window):
        now, total = time.time(), 0
        for f in list(self.susp_files):
            if f["t"] < now - window:
                break
            try:
                total += os.path.getsize(f["path"])
            except OSError:
                pass
        return total

    def _culprits(self, est_bytes=0):
        now_snap = self._io_snapshot()
        base = self.io_hist[0][1] if self.io_hist else {}
        mine = {os.getpid()} | {w.proc.pid for pool in (self.agent.rt_pool, self.agent.scan_pool, self.agent.exec_pool)
                                for w in pool.workers if w.proc}
        trusted = {t.lower() for t in self.cfg().get("trusted_programs", [])}
        ranked = []
        for pid, (wb, wc, name) in now_snap.items():
            if pid in mine or pid <= 4:
                continue
            b0 = base.get(pid, (0, 0, name))
            dwb, dwc = wb - b0[0], wc - b0[1]
            if dwb <= 0 and dwc <= 0:
                continue
            ranked.append((dwb, dwc, pid, name))
        ranked.sort(reverse=True)
        out = []
        top = 0
        for dwb, dwc, pid, name in ranked[:8]:
            try:
                exe = psutil.Process(pid).exe()
            except (psutil.Error, OSError):
                exe = ""
            lname = (name or "").lower()
            if exe.lower() in trusted:
                continue
            sys_path = exe.lower().startswith((os.environ.get("SystemRoot", r"C:\Windows").lower() + "\\",
                                               r"c:\program files"))
            if lname in TRUSTED_WRITERS or (sys_path and lname not in SCRIPT_HOSTS):
                continue
            if not top:
                top = dwb
            # only programs that wrote a comparable amount to what was encrypted (avoid freezing
            # innocent apps that happened to be writing at the same time)
            need = max(0.5 * est_bytes if est_bytes else 0.5 * top, 64 * 1024)
            if dwb >= need:
                out.append({"pid": pid, "name": name, "exe": exe, "written": dwb, "writes": dwc})
        return out[:2]

    def trigger(self, reason, path):
        now = time.time()
        if now - self.last_trigger < 3:
            return
        self.last_trigger = now
        culprits = self._culprits(self._affected_bytes(float(self.cfg().get("burst_window_s", 20))))
        action = self.cfg().get("action", "suspend")
        done = []
        for c in culprits:
            try:
                p = psutil.Process(c["pid"])
                if action == "kill":
                    p.kill()
                    c["state"] = "killed"
                else:
                    p.suspend()
                    c["state"] = "suspended"
                    self.suspended[c["pid"]] = dict(c, t=now, reason=reason)
                done.append(c)
            except (psutil.Error, OSError) as e:
                c["state"] = "failed: %s" % e
                done.append(c)
            if c.get("exe"):
                threading.Thread(target=self._scan_exe, args=(c,), daemon=True).start()
        inc = {"t": now, "reason": reason, "path": path, "processes": done}
        self.incidents.insert(0, inc)
        del self.incidents[30:]
        who = ", ".join("%s (pid %d) %s" % (c["name"], c["pid"], c.get("state")) for c in done) or \
            "no suspicious writer found"
        self.event("ransomware", "critical", "Ransomware behaviour: " + reason, path,
                   {"processes": done, "action": action}, notify=True)
        log.warning("ransomware trigger: %s -> %s", reason, who)
        # re-plant decoys that were destroyed
        threading.Timer(5, self.plant).start()

    def _scan_exe(self, c):
        r = self.agent.rt_pool.scan(c["exe"], dict(config.load()["scan"]))
        if r.get("ok") and r["result"]["found"]:
            actions.handle(c["exe"], r["result"], "ransomware", pid=c["pid"])

    # ---------------------------------------------------------------- command rules
    def hook(self, info):
        if not self.running or not self.cfg().get("block_recovery_tampering", True):
            return False
        for exe, rx, what in CMD_RULES:
            if info["name"] == exe and rx.search(info.get("cmdline") or ""):
                actions.kill_pid(info["pid"])
                self.blocked_cmds += 1
                self.event("ransomware", "critical", "Blocked attempt to %s" % what, info.get("exe") or exe,
                           {"cmdline": (info.get("cmdline") or "")[:500], "parent": info.get("parent"),
                            "parent_exe": info.get("parent_exe")}, notify=True)
                return True
        return False

    # ---------------------------------------------------------------- snapshots
    def _snap_state(self):
        try:
            return json.loads((self.dir / "snapshots.json").read_text())
        except Exception:
            return {"ids": [], "last": 0}

    def snapshot(self):
        st = self._snap_state()
        made = []
        for vol in self.cfg().get("snapshot_volumes", ["C:\\"]):
            out = ps("$r = ([wmiclass]'root\\cimv2:Win32_ShadowCopy').Create('%s','ClientAccessible'); "
                     "\"$($r.ReturnValue)|$($r.ShadowID)\"" % vol.replace("'", "''"), timeout=300)
            rc, _, sid = out.strip().partition("|")
            if rc != "0":
                raise RuntimeError("shadow copy of %s failed (code %s)" % (vol, rc))
            st["ids"].append(sid)
            made.append(sid)
        keep = int(self.cfg().get("snapshots_keep", 7)) * max(1, len(self.cfg().get("snapshot_volumes", ["C:\\"])))
        while len(st["ids"]) > keep:
            old = st["ids"].pop(0)
            ps("Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq '%s' } | Remove-CimInstance" % old,
               check=False, timeout=120)
        st["last"] = time.time()
        (self.dir / "snapshots.json").write_text(json.dumps(st))
        self.event("ransomware", "info", "Recovery snapshot created", ", ".join(self.cfg().get("snapshot_volumes",
                                                                                              ["C:\\"])))
        return made

    def snapshots(self):
        ours = set(self._snap_state()["ids"])
        rows = ps_json("Get-CimInstance Win32_ShadowCopy | Select-Object ID, DeviceObject, VolumeName, "
                       "@{n='Created';e={$_.InstallDate.ToString('o')}}")
        vols = {v["DeviceID"]: v.get("DriveLetter") for v in
                ps_json("Get-CimInstance Win32_Volume | Select-Object DeviceID, DriveLetter")}
        out = []
        for r in rows:
            out.append({"id": r["ID"], "device": r["DeviceObject"], "created": r.get("Created"),
                        "drive": vols.get(r.get("VolumeName")), "ours": r["ID"] in ours})
        return sorted(out, key=lambda x: x.get("created") or "", reverse=True)

    def _snap_loop(self):
        while not self.stop_ev.wait(300):
            hrs = float(self.cfg().get("snapshot_every_hours", 24) or 0)
            if hrs and time.time() - self._snap_state().get("last", 0) > hrs * 3600:
                try:
                    self.snapshot()
                except Exception as e:
                    log.warning("snapshot: %s", e)
                    self.event("ransomware", "warning", "Recovery snapshot failed: %s" % e)
                    st = self._snap_state()
                    st["last"] = time.time() - (hrs - 1) * 3600      # retry in an hour
                    (self.dir / "snapshots.json").write_text(json.dumps(st))

    # ---------------------------------------------------------------- lifecycle
    def start(self):
        self.stop_ev.clear()
        if self.cfg().get("canaries", True):
            self.plant()
        for f in self.folders():
            w = FolderWatch(f, self.sink)
            w.start()
            self.watchers.append(w)
        threading.Thread(target=self._io_sampler, daemon=True, name="rw-io").start()
        threading.Thread(target=self._snap_loop, daemon=True, name="rw-snap").start()
        if self.hook not in self.agent.proc.hooks:
            self.agent.proc.hooks.append(self.hook)

    def stop(self):
        self.stop_ev.set()
        if self.hook in self.agent.proc.hooks:
            self.agent.proc.hooks.remove(self.hook)
        for w in self.watchers:
            w.stop()
        self.watchers = []
        self.remove_canaries()

    def status(self):
        st = self._snap_state()
        return {"folders": self.folders(), "watching": [w.root for w in self.watchers if w.is_alive()],
                "canaries": len(self.canaries), "incidents": self.incidents[:10],
                "suspended": list(self.suspended.values()), "blocked_commands": self.blocked_cmds,
                "suspicious_files": list(self.susp_files)[:15], "last_snapshot": st.get("last"),
                "snapshot_count": len(st.get("ids", []))}

    def action(self, name, args):
        pid = int(args.get("pid", 0) or 0)
        if name in ("kill", "resume", "trust"):
            info = self.suspended.pop(pid, None)
            p = psutil.Process(pid)
            if name == "kill":
                p.kill()
            else:
                p.resume()
            if name == "trust" and (info or {}).get("exe"):
                lst = [x for x in self.cfg().get("trusted_programs", []) if x.lower() != info["exe"].lower()]
                self.save_cfg({"trusted_programs": lst + [info["exe"]]})
            self.event("ransomware", "info", "%s %s (pid %d)" % ({"kill": "Killed", "resume": "Resumed",
                                                                   "trust": "Trusted and resumed"}[name],
                                                                  (info or {}).get("name", "process"), pid))
            return {"ok": True}
        if name == "snapshot":
            return {"ok": True, "ids": self.snapshot()}
        if name == "snapshots":
            return {"snapshots": self.snapshots()}
        if name == "browse":
            snaps = {s["id"]: s for s in self.snapshots()}
            s = snaps.get(args.get("id"))
            if not s:
                raise ValueError("snapshot not found")
            link = self.dir / "browse" / ("%s-%s" % ((s.get("drive") or "vol").strip(":\\"),
                                                    (s.get("created") or "")[:16].replace(":", "")))
            link.parent.mkdir(exist_ok=True)
            if not link.exists():
                run(["cmd", "/c", "mklink", "/d", str(link), s["device"] + "\\"], check=True)
            os.startfile(str(link))
            return {"ok": True, "path": str(link)}
        if name == "untrust":
            lst = [x for x in self.cfg().get("trusted_programs", []) if x.lower() != args.get("exe", "").lower()]
            self.save_cfg({"trusted_programs": lst})
            return {"ok": True}
        return super().action(name, args)
