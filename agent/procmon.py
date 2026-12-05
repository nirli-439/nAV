"""Process-start monitor: scans the executable (and script arguments) of every new
process; terminates the process if a signature/YARA threat is found."""
import logging
import os
import re
import shlex
import threading

import psutil

import pythoncom
import win32com.client

import actions
import config
import store

log = logging.getLogger("procmon")
INTERPRETERS = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe",
                "rundll32.exe", "regsvr32.exe", "msiexec.exe", "python.exe", "pythonw.exe",
                "java.exe", "javaw.exe", "node.exe", "installutil.exe", "regasm.exe"}
PATHLIKE = re.compile(r'[A-Za-z]:\\[^"<>|*?\r\n]+')


def subprocess_list2cmdline(args):
    import subprocess
    return subprocess.list2cmdline(args)


class ProcMon(threading.Thread):
    def __init__(self, rt):
        super().__init__(daemon=True, name="procmon")
        self.rt = rt
        self.running = True
        self.seen = 0
        self.hooks = []          # fn(info) -> True if it killed/blocked the process
        self.me = os.getpid()

    def run(self):
        pythoncom.CoInitialize()
        wmi = win32com.client.GetObject(r"winmgmts:{impersonationLevel=impersonate}!\\.\root\cimv2")
        try:
            watcher = wmi.ExecNotificationQuery("SELECT * FROM Win32_ProcessStartTrace")
            mode = "trace"
        except Exception:
            watcher = wmi.ExecNotificationQuery(
                "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'")
            mode = "poll"
        log.info("process monitor running (%s)", mode)
        while self.running:
            try:
                ev = watcher.NextEvent(1000)
            except Exception:
                continue          # timeout
            try:
                cmd = None
                if mode == "trace":
                    pid = int(ev.ProcessID)
                    ppid = int(ev.ParentProcessID)
                    name = str(ev.ProcessName)
                else:
                    pid = int(ev.TargetInstance.ProcessId)
                    ppid = int(ev.TargetInstance.ParentProcessId or 0)
                    name = str(ev.TargetInstance.Name)
                    cmd = ev.TargetInstance.CommandLine
                self.dispatch(pid, ppid, name, cmd, wmi)
            except Exception:
                log.exception("procmon event")

    def dispatch(self, pid, ppid, name, cmd, wmi):
        if ppid == self.me:
            return               # our own helpers (powershell for settings, scan workers)
        self.seen += 1
        info = {"pid": pid, "ppid": ppid, "name": name.lower(), "exe": None, "cmdline": cmd or "",
                "parent": "", "parent_exe": None, "parent_cmdline": ""}
        if self.hooks:
            try:
                p = psutil.Process(pid)
                info["exe"] = p.exe()
                if not cmd:
                    info["cmdline"] = subprocess_list2cmdline(p.cmdline())
            except (psutil.Error, OSError):
                pass
            if not info["cmdline"] and not cmd:
                try:
                    for r in wmi.ExecQuery("SELECT CommandLine FROM Win32_Process WHERE ProcessId=%d" % pid):
                        info["cmdline"] = r.CommandLine or ""
                except Exception:
                    pass
            try:
                pp = psutil.Process(ppid)
                info["parent"] = pp.name().lower()
                info["parent_exe"] = pp.exe()
            except (psutil.Error, OSError):
                pass
            for hook in list(self.hooks):
                try:
                    if hook(info):
                        return
                except Exception:
                    log.exception("process hook")
        if self.rt.active and config.load()["realtime"].get("process_monitor", True):
            self.on_start(pid, name, wmi, info.get("exe"))

    def on_start(self, pid, name, wmi, exe=None):
        exe = exe or actions.process_image(pid)
        targets = []
        if exe:
            targets.append(exe)
        if name.lower() in INTERPRETERS:
            try:
                rows = wmi.ExecQuery("SELECT CommandLine FROM Win32_Process WHERE ProcessId=%d" % pid)
                for r in rows:
                    cmd = r.CommandLine or ""
                    for m in PATHLIKE.findall(cmd):
                        p = m.strip().rstrip("'\",;")
                        if os.path.isfile(p) and os.path.normcase(p) != os.path.normcase(exe or ""):
                            targets.append(p)
            except Exception:
                pass
        for t in targets:
            if self.rt.excluded(t):
                continue
            r = self.rt.pool.scan(t, dict(config.load()["scan"]))
            if r.get("ok") and r["result"]["found"]:
                res = r["result"]
                kill_pid = pid if res.get("scanner_id") != "heuristic" else None
                d = actions.handle(t, res, "process", pid=kill_pid)
                store.add_event("process", "critical" if kill_pid else "warning",
                                ("Blocked process %s" if kill_pid else "Suspicious process %s") % name,
                                t, "process", {"pid": pid, "action": d.get("action")})
