"""Change Tracker: remembers everything that can start by itself or let someone in, and reports what is new.

Tracks scheduled tasks, services, drivers, startup folders, WMI event subscriptions, administrator accounts and
inbound firewall rules. (Registry startup entries have their own module, Registry Defender.) The last state is kept on
disk, so changes made while nAV wasn't running are reported too. Changes are rated by what they run and from where;
only the ones that aren't clearly normal raise an event, which the SOC Analyst then investigates.
"""
import json
import logging
import os
import re
import shutil
import threading
import time
import uuid
import winreg
import xml.etree.ElementTree as ET

import actions
import config
import reputation
import store
from procmon import INTERPRETERS
from . import Module, module_dir, signer_of, socfix
from .regdefender import command_path

log = logging.getLogger("changes")
KINDS = {"task": "scheduled task", "service": "service", "driver": "driver", "startup": "startup folder item",
         "wmi": "WMI event subscription", "admin": "administrator account", "firewall": "inbound firewall rule"}
FIX = {"task": "disable_task", "service": "disable_service", "driver": "disable_service", "firewall": "disable_firewall_rule"}
WIN = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
TEMPISH = re.compile(r"\\(temp|tmp|downloads)\\|\\users\\public\\|\\windows\\(temp|tasks)\\|\\\$recycle\.bin\\")
LURE = re.compile(r"(?i)\s-e(nc?(odedcommand)?)?\s+[\w+/=]{16,}|-w(indowstyle)?\s+h|downloadstring|downloadfile|invoke-webrequest|"
                  r"\biwr\b|\biex\b|frombase64|\bcurl\b|bitsadmin|certutil|https?://")
OWN_DIRS = tuple(os.path.normcase(str(d)) + os.sep for d in (config.ROOT, config.DATA_DIR))
KEEP = 300


# ---------------------------------------------------------------- what is there now
def tasks():
    import win32com.client
    s = win32com.client.Dispatch("Schedule.Service")
    s.Connect()
    out, todo = {}, [s.GetFolder("\\")]
    while todo:
        f = todo.pop()
        todo += list(f.GetFolders(0))
        for t in f.GetTasks(1):                              # 1 = hidden ones too
            try:
                out[t.Path] = dict(parse_task(t.Xml), off=not t.Enabled)
            except Exception as e:
                log.debug("task %s: %s", t.Path, e)
    return out


_names = {}


def account(sid):
    """User ids as names; well-known ones (SYSTEM...) stay as they are because rate() compares them."""
    if sid.startswith("S-1-5-21-") and sid not in _names:
        import win32security
        try:
            n, dom, _ = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(sid))
            _names[sid] = "%s\\%s" % (dom, n)
        except Exception:
            return sid
    return _names.get(sid, sid)


def parse_task(xml):
    r = ET.fromstring(xml.encode("utf-16") if xml.startswith("<?xml") else xml)
    tag = lambda e: e.tag.rpartition("}")[2]
    txt = {}
    run = []
    for e in r.iter():
        n = tag(e)
        if n in ("UserId", "GroupId", "RunLevel", "Date") and n not in txt:
            txt[n] = (e.text or "").strip()
        elif n == "Exec":
            p = {tag(c): (c.text or "").strip() for c in e}
            c = p.get("Command", "").strip('"')
            run.append((('"%s"' % c) if " " in c else c) + (" " + p["Arguments"] if p.get("Arguments") else ""))
        elif n == "ComHandler":
            run.append("COM " + next((c.text or "" for c in e if tag(c) == "ClassId"), ""))
    return {"run": " ; ".join(run), "as": account(txt.get("UserId") or txt.get("GroupId", "")),
            "level": "highest" if txt.get("RunLevel") == "HighestAvailable" else "", "created": txt.get("Date", "")[:19]}


def services():
    """(services, drivers) from the registry: complete and fast."""
    svc, drv = {}, {}
    root = r"SYSTEM\CurrentControlSet\Services"

    def val(k, n, d=""):
        try:
            return winreg.QueryValueEx(k, n)[0]
        except OSError:
            return d
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root) as k:
        for i in range(winreg.QueryInfoKey(k)[0]):
            try:
                name = winreg.EnumKey(k, i)
                with winreg.OpenKey(k, name) as s:
                    typ, path = val(s, "Type", 0), val(s, "ImagePath")
                    if not isinstance(typ, int) or not path or typ & 0x80:      # 0x80: per-logon copy of a user service
                        continue
                    try:
                        with winreg.OpenKey(s, "Parameters") as p:
                            dll = val(p, "ServiceDll")
                    except OSError:
                        dll = val(s, "ServiceDll")
                    v = {"run": str(path), "dll": str(dll or ""), "as": str(val(s, "ObjectName")), "off": val(s, "Start", 3) == 4}
            except OSError:
                continue
            (drv if typ & 3 else svc)[name] = v
    return svc, drv


def startup():
    import win32com.client
    sh, out = win32com.client.Dispatch("WScript.Shell"), {}
    for d in (os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"),
              os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), r"Microsoft\Windows\Start Menu\Programs\StartUp")):
        for f in os.listdir(d) if os.path.isdir(d) else []:
            p = os.path.join(d, f)
            if f.lower() == "desktop.ini" or os.path.isdir(p):
                continue
            run = '"%s"' % p
            if f.lower().endswith(".lnk"):
                try:
                    l = sh.CreateShortcut(p)
                    if l.TargetPath:
                        run = '"%s" %s' % (l.TargetPath, l.Arguments)
                except Exception:
                    pass
            out[p] = {"run": run.strip()}
    return out


def wmi():
    import win32com.client
    w, out = win32com.client.GetObject(r"winmgmts:\\.\root\subscription"), {}
    for cls, props in (("CommandLineEventConsumer", ("CommandLineTemplate", "ExecutablePath")),
                       ("ActiveScriptEventConsumer", ("ScriptText", "ScriptFileName"))):
        for c in w.InstancesOf(cls):
            out["%s: %s" % (cls, c.Name)] = {"run": " ".join(str(getattr(c, p) or "") for p in props).strip()[:600]}
    return out


def admins():
    import win32net
    import win32security
    group = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid("S-1-5-32-544"))[0]
    return {win32security.ConvertSidToStringSid(m["sid"]): {"name": m["domainandname"]}
            for m in win32net.NetLocalGroupGetMembers(None, group, 2)[0]}


def firewall():
    from .firewall import read_rules
    return {r["id"]: {"name": r["name"], "run": r["app"], "ports": "%s %s" % (r["protocol"], r["lport"]), "from": r["remote"], "to": r["local"],
                      "svc": r["svc"], "pkg": r["pkg"], "profiles": r["profiles"], "off": False}
            for r in read_rules() if r["enabled"] and r["dir"] == "in" and r["action"] == "allow"}


def snapshot():
    """{kind: {key: value}}. A kind that can't be read is left out, so it never looks as if everything was removed."""
    out = {}

    def add(kinds, fn):
        try:
            r = fn()
            out.update(zip(kinds, r) if len(kinds) > 1 else {kinds[0]: r})
        except Exception as e:
            log.warning("%s: %s", "/".join(kinds), e)
    add(("task",), tasks)
    add(("service", "driver"), services)
    add(("startup",), startup)
    add(("wmi",), wmi)
    add(("admin",), admins)
    add(("firewall",), firewall)
    return out


# ---------------------------------------------------------------- how bad does it look
def win_path(p):
    p = re.sub(r"(?i)^(\\\?\?\\|\\\\\?\\)", "", os.path.expandvars((p or "").strip()))
    p = re.sub(r"(?i)^\"?\\?systemroot\\", lambda m: WIN + "\\", p)
    return re.sub(r"(?i)^system32\\", lambda m: WIN + "\\system32\\", p)


def _own(exe, cmd):
    """nAV's own entries. nAV.exe is a Python: pointing it at a script elsewhere isn't ours."""
    return exe.startswith(OWN_DIRS) and all(os.path.normcase(p).startswith(OWN_DIRS) for p in re.findall(r'[A-Za-z]:\\[^"]+', cmd))


def rate(kind, v, signed=None):
    """(level low|medium|high, reasons, program). 'signed' is replaceable for tests."""
    signed = signed or trusted
    if kind == "admin":
        return "high", ["has full control of this PC"], ""
    if kind == "wmi":
        return "high", ["runs by itself on a system event, hidden from Task Scheduler and startup lists"], ""
    if kind == "firewall":
        anyone = v["from"] == v.get("to", "Any") == "Any" and v["ports"] in ("Any Any", "TCP Any", "UDP Any") and not v["run"] and not v["svc"] and not v["pkg"]
        return ("high", ["lets any device reach every port and program"], "") if anyone else ("low", [], v["run"])
    best = ("low", [], "")
    for cmd in (v["run"].split(" ; ") if kind == "task" else [v["run"]]) + ([v["dll"]] if v.get("dll") else []):
        r = _rate_command(win_path(cmd), v, signed)
        if ["low", "medium", "high"].index(r[0]) >= ["low", "medium", "high"].index(best[0]):
            best = r
    return best


_catalog = {}


def trusted(path):
    """Signed, either inside the file or (parts of Windows) in a catalog. The second check is slow, so it is remembered."""
    from .soctools import signed
    if signed(path):
        return True
    try:
        k = (path, os.stat(path).st_mtime_ns)
        if k not in _catalog:
            _catalog[k] = signer_of(path)[0] == "Valid"
        return _catalog[k]
    except Exception:
        return False


def _rate_command(cmd, v, signed):
    if cmd.startswith("COM "):
        return "low", [], ""
    cmd = re.sub(r"^\w+(?=\s|$)", lambda m: m[0] + ".exe" if m[0].lower() + ".exe" in INTERPRETERS else m[0], cmd)
    prog = command_path(cmd) or cmd
    if not os.path.dirname(prog):                            # a bare name is looked up in Windows' folder first
        sys32 = os.path.join(WIN, "system32", prog)
        prog = next((p for p in (sys32, sys32 + ".exe") if os.path.isfile(p)), None) or shutil.which(prog) or prog
    n = os.path.normcase(prog)
    first = os.path.basename(os.path.normcase(cmd.split('"')[1] if cmd.startswith('"') and cmd.count('"') > 1 else cmd.split(" ")[0]))
    if not os.path.splitext(first)[1]:
        first += ".exe"
    if _own(n, cmd):
        return "low", [], prog
    strong = v.get("level") == "highest" or v.get("as", "").lower() in ("localsystem", "system", "s-1-5-18")
    why, score = [], 0
    if LURE.search(cmd):
        why.append("its command line hides or downloads something")
        score += 3
    system = n.startswith(WIN + "\\") and not TEMPISH.search(n)
    exists = os.path.isfile(prog)
    good = system or (exists and bool(signed(prog)))
    if first in INTERPRETERS:
        if n == os.path.normcase(first) or os.path.basename(n) == first:
            if not n.startswith(WIN + "\\") or first not in ("rundll32.exe", "msiexec.exe"):
                why.append("it runs commands through " + first)
                score += 1
        elif not good:
            why.append("it runs a script or library through " + first)
            score += 1
    if os.path.isabs(prog) and not exists and not system:    # only an administrator can put a file into Windows' folders
        why.append("the file it runs doesn't exist")
        score += 1
    elif not good:
        why.append("the program isn't signed")
        score += 1
    if not good and TEMPISH.search(n):
        why.append("it runs from a temporary or download folder")
        score += 2
    elif not good and "\\users\\" in n:
        why.append("any program you run can replace it")
    if strong and score and not good:
        why.append("it runs with full rights")
        score += 2 if "\\users\\" in n else 0                  # a way to gain full rights
    return ("high" if score >= 3 else "medium" if score else "low"), why, prog


def different(a, b):
    """Disabling something is fine; turning it back on is a change."""
    skip = ("off", "created")
    return {k: x for k, x in a.items() if k not in skip} != {k: x for k, x in b.items() if k not in skip} or \
        bool(a.get("off") and not b.get("off"))


class ChangeTracker(Module):
    id = "changes"
    name = "Change Tracker"
    summary = ("Remembers every scheduled task, service, driver, startup item, administrator account and open firewall rule, and "
               "tells you when something new appears - also when it happened while nAV was off.")
    notify_category = "changes"

    def __init__(self, agent):
        super().__init__(agent)
        self.stop_ev = threading.Event()
        self.lock2 = threading.RLock()
        self.path = module_dir("changes") / "state.json"
        try:
            self.state = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            self.state = {}
        for k, d in (("baseline", {}), ("log", []), ("disabled", {})):
            self.state.setdefault(k, d)
        self.attention, self.checked, self.first = [], 0, True
        self.ours = {}                                       # (kind, key): when the user turned it back on through nAV

    def _save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state), "utf-8")
        tmp.replace(self.path)

    def label(self, kind, key, v):
        return v.get("name") or (os.path.basename(key) if kind == "startup" else key)

    def check(self, now=None):
        """Compare with the last state; returns the new log entries."""
        now = now or snapshot()
        with self.lock2:
            base, new, changed = self.state["baseline"], [], False
            for kind, items in now.items():
                old = base.get(kind)
                if old is None:                              # first look: remember, don't report
                    base[kind], changed = items, True
                    continue
                for key in sorted(set(old) | set(items)):
                    a, b = old.get(key), items.get(key)
                    if a is not None and b is not None and (not different(a, b) or (
                            time.time() - self.ours.get((kind, key), 0) < 300 and not different(dict(a, off=False), b))):
                        continue
                    level, why, prog = rate(kind, b) if b else ("low", [], "")
                    new.append({"id": uuid.uuid4().hex[:10], "t": time.time(), "kind": kind, "key": key,
                                "name": self.label(kind, key, b or a), "what": "removed" if b is None else "new" if a is None else "changed",
                                "old": a, "new": b, "level": level, "why": why, "program": prog,
                                "while_off": self.first and bool(self.checked or self.state.get("t"))})
                changed = changed or items != old
                base[kind] = items
            if new:
                self.state["log"] = (new + self.state["log"])[:KEEP]
            if changed or not self.checked:
                self.attention = self._attention(base)
            self.state["t"] = self.checked = time.time()
            if changed or self.first:
                self._save()
            self.first = False
        self._report(new)
        return new

    def _attention(self, base):
        """Already here and worth a look: rated high, still active."""
        out = []
        for kind, items in base.items():
            if kind == "admin":
                continue
            for key, v in items.items():
                if v.get("off"):
                    continue
                level, why, prog = rate(kind, v)
                if level == "high":
                    out.append({"kind": kind, "key": key, "name": self.label(kind, key, v), "value": v, "why": why, "program": prog})
        return out

    def mine(self, fix_type, target):
        """The user is undoing a fix: switching it back on is not a change to report."""
        self.ours.update({(k, target): time.time() for k, t in FIX.items() if t == fix_type})

    def _reputation(self, c):
        """A known-bad file behind a change settles it."""
        if os.path.isfile(c["program"]):
            try:
                r = reputation.lookup(actions.sha256_file(c["program"]))
            except (OSError, ValueError):
                return
            if r["status"] != "not checked":
                c["reputation"] = r
            if r.get("malicious", 0) >= 5:
                c["level"] = "high"
                c["why"] = ["%d of %d antivirus engines call it malicious" % (r["malicious"], r["engines"])] + c["why"]

    def _report(self, new):
        # firewall rules: the Firewall module alerts about those itself while it runs, except ones that look like nAV's own
        fw = self.agent.modules.mods.get("firewall")
        todo = [c for c in new if c["level"] != "low" and (c["kind"] != "firewall" or c["while_off"] or not (fw and fw.running)
                                                           or c["key"].startswith("nAV-"))]
        for c in todo[:20]:
            self._reputation(c)
        if any(c.get("reputation") for c in todo):
            with self.lock2:
                self._save()
        for c in todo:
            store.add_event("change", "warning", "%s %s: %s" % (c["what"].capitalize(), KINDS[c["kind"]], c["name"]), c["program"], self.id,
                            {"run": (c["new"] or {}).get("run", ""), "as": (c["new"] or {}).get("as", ""), "why": c["why"],
                             "while_nav_was_off": c["while_off"]})
        high = [c for c in todo if c["level"] == "high"]
        if len(high) > 3:
            actions.notify("%d changes to what runs on this PC" % len(high), "Open Change Tracker to see them.", "changes", "warning")
        else:
            for c in high:
                actions.notify("%s %s" % (c["what"].capitalize(), KINDS[c["kind"]]), "%s\n%s" % (c["name"], "; ".join(c["why"])),
                               "changes", "warning")

    def _loop(self, stop):
        import pythoncom
        pythoncom.CoInitialize()
        try:
            while not stop.is_set():
                try:
                    self.check()
                    self.error = ""
                except Exception as e:
                    log.exception("check")
                    self.error = str(e)
                stop.wait(max(20, int(self.cfg().get("check_seconds", 60) or 60)))
        finally:
            pythoncom.CoUninitialize()

    def start(self):
        self.stop_ev, self.first = threading.Event(), True
        threading.Thread(target=self._loop, args=(self.stop_ev,), daemon=True, name="changes").start()

    def stop(self):
        self.stop_ev.set()

    def on_settings(self):
        pass                                                 # read on every round

    def status(self):
        with self.lock2:
            off = self.state["disabled"]
            base, seen, rows = self.state["baseline"], set(), []
            for c in self.state["log"][:150]:                # only the newest entry of something still active can be turned off
                cur, k = base.get(c["kind"], {}).get(c["key"]), (c["kind"], c["key"])
                rows.append(dict(c, active=bool(cur and not cur.get("off") and k not in seen)))
                seen.add(k)
            return {"counts": {k: len(v) for k, v in base.items()}, "checked": self.checked,
                    "attention": self.attention, "log": rows, "kinds": KINDS, "fixable": list(FIX),
                    "disabled": [{"id": k, "label": f["label"], "detail": f["detail"], "t": f.get("t", 0)} for k, f in off.items()]}

    def action(self, name, args):
        if name == "disable":                                # {kind, key}: same checks as a SOC Analyst fix
            kind, key = args.get("kind"), args.get("key")
            if kind not in FIX:
                raise ValueError("this can't be turned off from here")
            f = socfix.prepare(self.agent, FIX[kind], key)
            if not f:
                raise RuntimeError("Windows' and nAV's own items can't be turned off from here, or it is already off")
            socfix.apply(self.agent, f)
            with self.lock2:
                self.state["disabled"][uuid.uuid4().hex[:10]] = f
                cur = self.state["baseline"].get(kind, {}).get(key)
                if cur:
                    cur["off"] = True
                self.attention = [x for x in self.attention if (x["kind"], x["key"]) != (kind, key)]
                self._save()
            store.add_event("info", "info", "Change Tracker: " + f["label"], "", "user")
            return {"ok": True}
        if name == "enable":
            f = self.state["disabled"].get(args.get("id"))
            if not f:
                raise ValueError("unknown item")
            socfix.undo(self.agent, f)
            with self.lock2:
                self.state["disabled"].pop(args["id"], None)
                self._save()
            return {"ok": True}
        return super().action(name, args)
