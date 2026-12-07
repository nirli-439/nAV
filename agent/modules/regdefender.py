r"""Registry Defender - guards the registry places malware uses to start itself or take over Windows.

* Autostart (Run / RunOnce / policies Run, both 32- and 64-bit): every new entry's program is
  scanned; malware is removed from startup and quarantined, anything else is reported (Keep / Remove).
* Hijack points (Winlogon Shell/Userinit, Image File Execution Options debuggers, SilentProcessExit,
  AppInit_DLLs, BootExecute, LSA packages, the .exe file association): changes are reverted at once
  ("protect" mode) - you can allow a change you made on purpose.
* Tampering (policies that disable Task Manager, Registry Editor, Command Prompt, Defender):
  reverted in protect mode.
Baseline = the state when the module was first switched on, updated by every Keep / Allow.
"""
import json
import logging
import os
import re
import shlex
import threading
import time
import winreg

from modules import Module, module_dir

log = logging.getLogger("regdef")
HKLM, HKCU = winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER
HIVE = {"HKLM": HKLM, "HKCU": HKCU}
CV = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"

# (hive, key, value names or None = all, category, subkeys: value name to watch in each subkey)
WATCH = [
    ("HKCU", CV + r"\Run", None, "autostart", None), ("HKCU", CV + r"\RunOnce", None, "autostart", None),
    ("HKLM", CV + r"\Run", None, "autostart", None), ("HKLM", CV + r"\RunOnce", None, "autostart", None),
    ("HKLM32", CV + r"\Run", None, "autostart", None), ("HKLM32", CV + r"\RunOnce", None, "autostart", None),
    ("HKCU", CV + r"\Policies\Explorer\Run", None, "autostart", None),
    ("HKLM", CV + r"\Policies\Explorer\Run", None, "autostart", None),
    ("HKLM", NT + r"\Winlogon", ["Shell", "Userinit", "Taskman", "AppSetup"], "hijack", None),
    ("HKCU", NT + r"\Winlogon", ["Shell"], "hijack", None),
    ("HKLM", NT + r"\Windows", ["AppInit_DLLs", "LoadAppInit_DLLs"], "hijack", None),
    ("HKLM32", NT + r"\Windows", ["AppInit_DLLs", "LoadAppInit_DLLs"], "hijack", None),
    ("HKLM", NT + r"\Image File Execution Options", None, "hijack", "Debugger"),
    ("HKLM", NT + r"\SilentProcessExit", None, "hijack", "MonitorProcess"),
    ("HKLM", r"SYSTEM\CurrentControlSet\Control\Session Manager", ["BootExecute"], "hijack", None),
    ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", ["Security Packages", "Authentication Packages",
                                                       "Notification Packages"], "hijack", None),
    ("HKLM", r"SOFTWARE\Classes\exefile\shell\open\command", [""], "hijack", None),
    ("HKCU", r"Software\Classes\exefile\shell\open\command", [""], "hijack", None),
    ("HKCU", CV + r"\Policies\System", ["DisableTaskMgr", "DisableRegistryTools"], "tamper", None),
    ("HKLM", CV + r"\Policies\System", ["DisableTaskMgr", "DisableRegistryTools", "EnableLUA"], "tamper", None),
    ("HKCU", r"Software\Policies\Microsoft\Windows\System", ["DisableCMD"], "tamper", None),
    ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender", ["DisableAntiSpyware", "DisableAntiVirus"], "tamper", None),
    ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
     ["DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection"], "tamper", None),
]
CAT = {"autostart": "Startup programs", "hijack": "Windows hijack points", "tamper": "Security settings"}


def _open(hive, key):
    view = winreg.KEY_WOW64_32KEY if hive == "HKLM32" else winreg.KEY_WOW64_64KEY
    return winreg.OpenKey(HIVE[hive.replace("32", "")], key, 0, winreg.KEY_READ | view)


def _values(hive, key, names=None):
    out = {}
    try:
        with _open(hive, key) as k:
            if names is not None:
                for n in names:
                    try:
                        v, t = winreg.QueryValueEx(k, n)
                        out[n] = [t, v if not isinstance(v, bytes) else v.hex()]
                    except OSError:
                        pass
                return out
            i = 0
            while True:
                try:
                    n, v, t = winreg.EnumValue(k, i)
                except OSError:
                    break
                out[n] = [t, v if not isinstance(v, bytes) else v.hex()]
                i += 1
    except OSError:
        pass
    return out


def _subkey_values(hive, key, name):
    out = {}
    try:
        with _open(hive, key) as k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                v = _values(hive, key + "\\" + sub, [name])
                if v:
                    out[sub + "\\" + name] = v[name]
    except OSError:
        pass
    return out


def snapshot():
    """{ 'HIVE\\key|value': [type, data] }"""
    snap = {}
    for hive, key, names, cat, sub in WATCH:
        vals = _subkey_values(hive, key, sub) if sub else _values(hive, key, names)
        for n, v in vals.items():
            snap["%s\\%s|%s" % (hive, key, n)] = v
    return snap


def category(loc):
    hive_key = loc.split("|")[0]
    for hive, key, names, cat, sub in WATCH:
        if hive_key.startswith("%s\\%s" % (hive, key)):
            return cat
    return "autostart"


def _write(loc, val):
    """Set (val=[type, data]) or delete (val=None) one watched value."""
    hk, _, name = loc.partition("|")
    hive, _, key = hk.partition("\\")
    if "\\" in name and name.endswith(("\\Debugger", "\\MonitorProcess")):    # IFEO-style subkey value
        sub, _, name = name.rpartition("\\")
        key = key + "\\" + sub
    view = winreg.KEY_WOW64_32KEY if hive == "HKLM32" else winreg.KEY_WOW64_64KEY
    root = HIVE[hive.replace("32", "")]
    if val is None:
        try:
            with winreg.OpenKey(root, key, 0, winreg.KEY_SET_VALUE | view) as k:
                winreg.DeleteValue(k, name)
        except FileNotFoundError:
            pass
        return
    t, data = val
    if t in (winreg.REG_BINARY,) and isinstance(data, str):
        data = bytes.fromhex(data)
    with winreg.CreateKeyEx(root, key, 0, winreg.KEY_SET_VALUE | view) as k:
        winreg.SetValueEx(k, name, 0, t, data)


def command_path(cmd):
    """Program a startup command runs: 'C:\\x\\a.exe' -arg / rundll32 x.dll,Entry / %ENV%\\x.exe"""
    cmd = os.path.expandvars(str(cmd or "")).strip()
    try:
        parts = shlex.split(cmd, posix=False)
    except ValueError:
        parts = cmd.split()
    if not parts:
        return ""
    exe = parts[0].strip('"')
    if os.path.basename(exe).lower() in ("rundll32.exe", "rundll32", "regsvr32.exe", "mshta.exe", "wscript.exe",
                                         "cscript.exe", "powershell.exe", "cmd.exe") and len(parts) > 1:
        for p in parts[1:]:
            p = p.strip('"').split(",")[0]
            if re.search(r"\.(dll|js|vbs|ps1|hta|bat|cmd|exe)$", p, re.I):
                return p
    if not os.path.exists(exe):
        m = re.match(r'^"?([a-z]:\\[^"]+?\.(exe|dll|bat|cmd|com|scr))', cmd, re.I)    # unquoted path with spaces
        if m:
            return m.group(1)
    return exe


def show(v):
    if not v:
        return "(none)"
    data = v[1]
    return " | ".join(data) if isinstance(data, list) else str(data)


class RegistryDefender(Module):
    id = "registry"
    name = "Registry Defender"
    summary = ("Guards the registry places malware uses to start with Windows or take it over: startup entries, "
               "Winlogon, debugger hijacks, AppInit DLLs, the .exe association and policies that disable your tools.")
    needs_admin = True
    notify_category = "protection"

    def __init__(self, agent):
        super().__init__(agent)
        self.stop_ev = threading.Event()
        self.path = module_dir("registry") / "state.json"
        try:
            self.state = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            self.state = {}
        self.state.setdefault("baseline", None)
        self.state.setdefault("changes", [])
        self.lock2 = threading.Lock()

    def _save(self):
        self.path.write_text(json.dumps(self.state), "utf-8")

    def _scan(self, path):
        try:
            if path and os.path.isfile(path):
                r = self.agent.scan_pool.scan(path, dict(__import__("config").load()["scan"]), timeout=60)
                return r.get("result") if r.get("ok") else None
        except Exception:
            log.exception("scan %s", path)
        return None

    def _record(self, loc, old, new, action, extra=None):
        c = dict({"id": "%x" % int(time.time() * 1000), "t": time.time(), "loc": loc, "cat": category(loc),
                  "old": old, "new": new, "action": action}, **(extra or {}))
        self.state["changes"] = ([c] + self.state["changes"])[:200]
        return c

    def check(self):
        with self.lock2:
            now = snapshot()
            base = self.state["baseline"]
            if base is None:
                self.state["baseline"] = now
                self._save()
                return
            protect = self.cfg().get("mode", "protect") == "protect"
            changed = False
            for loc in sorted(set(base) | set(now)):
                old, new = base.get(loc), now.get(loc)
                if old == new:
                    continue
                changed = True
                cat = category(loc)
                name = loc.split("|")[-1] or "(default)"
                if cat == "autostart":
                    if new is None:                             # a startup entry went away: just follow
                        base.pop(loc, None)
                        self._record(loc, old, None, "removed")
                        continue
                    target = command_path(new[1] if not isinstance(new[1], list) else new[1][0])
                    res = self._scan(target)
                    import actions
                    if res and res.get("found") and not actions.is_weak(res) and not actions.is_allowed(target, res):
                        _write(loc, old)                          # take it back out of startup
                        actions.handle(target, res, "registry")
                        self._record(loc, old, new, "blocked", {"target": target, "detection": res.get("malware_name")})
                        self.event("registry", "critical", "Malware tried to start with Windows: %s" % name, target,
                                   {"loc": loc, "detection": res.get("malware_name")})
                        continue
                    base[loc] = new
                    self._record(loc, old, new, "new" if old is None else "changed", {"target": target})
                    self.event("registry", "warning", "New startup program: %s" % name, target, {"loc": loc}, notify=True)
                    continue
                if protect:
                    try:
                        _write(loc, old)
                        self._record(loc, old, new, "reverted")
                        self.event("registry", "critical", "Blocked a change to %s: %s" % (CAT[cat].lower(), name),
                                   show(new), {"loc": loc}, notify=True)
                    except OSError as e:
                        self._record(loc, old, new, "revert-failed", {"error": str(e)})
                        self.event("registry", "critical", "Could not undo a change to %s" % name, show(new),
                                   {"loc": loc}, notify=True)
                else:
                    base[loc] = new
                    self._record(loc, old, new, "changed")
                    self.event("registry", "warning", "%s changed: %s" % (CAT[cat], name), show(new), {"loc": loc},
                               notify=True)
            if changed:
                self._save()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                self.check()                   # ponytail: 3 s poll; RegNotifyChangeKeyValue if it must be instant
            except Exception:
                log.exception("registry check")
            self.stop_ev.wait(3)

    def start(self):
        self.stop_ev.clear()
        threading.Thread(target=self._loop, daemon=True, name="regdef").start()

    def stop(self):
        self.stop_ev.set()

    def on_settings(self):
        pass

    def status(self):
        base = self.state["baseline"] or {}
        startup = []
        for loc, v in sorted(base.items()):
            if category(loc) == "autostart":
                hk, _, name = loc.partition("|")
                startup.append({"loc": loc, "name": name, "where": hk.replace(CV, "...").replace("HKLM32", "HKLM (32-bit)"),
                                "command": show(v), "target": command_path(v[1] if not isinstance(v[1], list) else v[1][0])})
        ch = self.state["changes"]
        return {"watched": len(WATCH), "values": len(base), "startup": startup, "changes": ch[:60],
                "blocked": sum(1 for c in ch if c["action"] in ("reverted", "blocked")),
                "mode": self.cfg().get("mode", "protect")}

    def action(self, name, args):
        args = args or {}
        with self.lock2:
            base = self.state["baseline"] or {}
            if name == "allow":                     # a reverted change was wanted: apply it and trust it
                c = next((x for x in self.state["changes"] if x["id"] == args.get("id")), None)
                if not c or c["action"] not in ("reverted", "blocked"):
                    raise ValueError("nothing to allow")
                _write(c["loc"], c["new"])
                base[c["loc"]] = c["new"]
                if c["new"] is None:
                    base.pop(c["loc"], None)
                c["action"] = "allowed"
            elif name == "revert":                  # undo a reported change (e.g. a new startup program)
                c = next((x for x in self.state["changes"] if x["id"] == args.get("id")), None)
                if not c:
                    raise ValueError("unknown change")
                _write(c["loc"], c["old"])
                if c["old"] is None:
                    base.pop(c["loc"], None)
                else:
                    base[c["loc"]] = c["old"]
                c["action"] = "undone"
            elif name == "remove_startup":
                loc = args.get("loc", "")
                if loc not in base or category(loc) != "autostart":
                    raise ValueError("unknown startup entry")
                old = base.pop(loc)
                _write(loc, None)
                self._record(loc, old, None, "removed-by-you")
            elif name == "rebaseline":
                self.state["baseline"] = snapshot()
            else:
                return super().action(name, args)
            self._save()
        return {"ok": True}
