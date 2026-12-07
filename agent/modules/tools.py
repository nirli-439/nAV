"""System Tools - repair and reset tools, and handy Windows settings.

Repairs run as background jobs with live output: firewall reset, network (TCP/IP) reset,
Winsock reset, DNS cache flush, System File Checker (sfc /scannow), DISM component-store
check/repair and an online disk check.
"""
import logging
import re
import subprocess
import threading
import time

import tweaks
from modules import Module, NO_WINDOW, _env

log = logging.getLogger("tools")
H, L, ADV = tweaks.HKCU, tweaks.HKLM, tweaks.ADV

TWEAKS = [
    {"id": "show_ext", "group": "Explorer", "title": "Show file extensions",
     "desc": "Shows .exe, .pdf, .docx... in Explorer, so 'invoice.pdf.exe' can't pass for a PDF.",
     "values": [(H, ADV, "HideFileExt", 0, 1)], "note": "Open Explorer windows update after a refresh (F5)."},
    {"id": "show_hidden", "group": "Explorer", "title": "Show hidden files and folders",
     "desc": "Shows files marked hidden - malware likes to hide there.",
     "values": [(H, ADV, "Hidden", 1, 2)], "note": "Open Explorer windows update after a refresh (F5)."},
    {"id": "show_super", "group": "Explorer", "title": "Show protected operating-system files",
     "desc": "Also shows Windows' own protected files (desktop.ini, pagefile...). For advanced users.",
     "values": [(H, ADV, "ShowSuperHidden", 1, 0)], "note": "Open Explorer windows update after a refresh (F5)."},
    {"id": "end_task", "group": "Taskbar", "title": "'End task' in the taskbar right-click menu",
     "desc": "Right-click any app on the taskbar to force-close it without Task Manager (Windows 11).",
     "values": [(H, ADV + r"\TaskbarDeveloperSettings", "TaskbarEndTask", 1, 0)],
     "note": "Takes effect after Explorer restarts."},
    {"id": "verbose_status", "group": "Startup", "title": "Verbose startup and shutdown messages",
     "desc": "Shows what Windows is doing ('Stopping services...', 'Applying group policy...') instead of just 'Please wait'.",
     "values": [(L, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "VerboseStatus", 1, None)],
     "note": "Visible at the next sign-in, restart or shutdown."},
    {"id": "no_copilot", "group": "Windows AI", "title": "Turn off Windows Copilot",
     "desc": "Disables Copilot by policy and hides its taskbar button (use 'Remove Copilot app' to uninstall the app too).",
     "values": [(H, r"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1, None),
                (L, r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1, None),
                (H, ADV, "ShowCopilotButton", 0, None),
                (H, r"Software\Microsoft\Windows\Shell\Copilot\BingChat", "IsUserEligible", 0, None)],
     "note": "Takes effect after Explorer restarts or you sign in again."},
]

REPAIRS = {
    "flush_dns": {"title": "Flush DNS cache", "cmds": [["ipconfig", "/flushdns"]], "reboot": False,
                  "desc": "Clears cached website addresses. Harmless; fixes sites that moved."},
    "winsock_reset": {"title": "Reset Winsock", "cmds": [["netsh", "winsock", "reset"]], "reboot": True,
                      "desc": "Repairs the Windows network socket catalog (fixes 'connected but no internet' after "
                              "malware or a broken VPN/proxy). Restart needed."},
    "network_reset": {"title": "Reset network (TCP/IP)", "reboot": True,
                      "cmds": [["netsh", "int", "ip", "reset"], ["netsh", "int", "ipv6", "reset"],
                               ["netsh", "winhttp", "reset", "proxy"], ["ipconfig", "/flushdns"]],
                      "desc": "Resets TCP/IP settings, the system proxy and the DNS cache. Static IP settings are "
                              "lost. Restart needed."},
    "firewall_reset": {"title": "Reset Windows Firewall", "cmds": [["netsh", "advfirewall", "reset"]], "reboot": False,
                       "desc": "Restores the default Windows Firewall policy and DELETES all custom rules (programs "
                               "will ask for permission again)."},
    "sfc": {"title": "Verify system integrity (SFC)", "cmds": [["sfc", "/scannow"]], "reboot": False, "long": True,
            "desc": "System File Checker - verifies every protected Windows file and repairs damaged ones. 5-20 min."},
    "dism_scan": {"title": "Check Windows image (DISM)", "long": True, "reboot": False,
                  "cmds": [["DISM", "/Online", "/Cleanup-Image", "/ScanHealth"]],
                  "desc": "Checks the Windows component store that SFC repairs from. 2-10 min."},
    "dism_repair": {"title": "Repair Windows image (DISM)", "long": True, "reboot": False,
                    "cmds": [["DISM", "/Online", "/Cleanup-Image", "/RestoreHealth"]],
                    "desc": "Downloads clean copies from Windows Update and repairs the component store. "
                            "Run before SFC if SFC can't fix files. 10-30 min."},
    "chkdsk": {"title": "Check disk C: (online scan)", "cmds": [["chkdsk", "C:", "/scan"]], "reboot": False, "long": True,
               "desc": "Scans drive C: for file-system errors while Windows keeps running."},
}
def dec(b):
    """sfc writes UTF-16, the others the OEM code page."""
    if b.count(b"\x00") > len(b) // 4:
        return b.replace(b"\x00", b"").decode("utf-8", "replace")
    try:
        return b.decode("oem", "replace")
    except LookupError:
        return b.decode("cp437", "replace")


PCT = re.compile(r"(\d{1,3}(?:\.\d)?)\s*%")


class SystemTools(Module):
    id = "tools"
    name = "System Tools"
    summary = ("Repair and reset tools (firewall, network, Winsock, DNS, system file integrity, Windows image, disk) "
               "and useful Windows settings: file extensions, hidden files, End task on the taskbar, verbose "
               "startup/shutdown, turn off Copilot.")
    needs_admin = True

    def __init__(self, agent):
        super().__init__(agent)
        self.jobs = {}
        self.jlock = threading.Lock()

    def status(self):
        return {"tweaks": tweaks.describe(TWEAKS),
                "repairs": [dict(id=k, title=v["title"], desc=v["desc"], reboot=v["reboot"], long=v.get("long", False),
                                 job=self.jobs.get(k)) for k, v in REPAIRS.items()],
                "running": [k for k, j in self.jobs.items() if j.get("state") == "running"]}

    def _run_job(self, rid):
        spec = REPAIRS[rid]
        job = self.jobs[rid]
        out = []
        rc = 0
        try:
            for cmd in spec["cmds"]:
                out.append("> " + " ".join(cmd))
                p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                     creationflags=NO_WINDOW, env=_env())
                buf = b""
                while True:
                    ch = p.stdout.read(256)
                    if not ch:
                        break
                    buf += ch
                    text = dec(buf)
                    parts = re.split(r"[\r\n]+", text)
                    lines = [x.strip() for x in parts if x.strip()]
                    m = PCT.findall(text[-200:])
                    if m:
                        try:
                            job["pct"] = min(100.0, float(m[-1]))
                        except ValueError:
                            pass
                    job["output"] = "\n".join((out + lines)[-60:])
                rc = p.wait()
                text = dec(buf)
                lines = [x.strip() for x in re.split(r"[\r\n]+", text) if x.strip()]
                # keep only the last progress line of each kind
                clean = []
                for x in lines:
                    if clean and PCT.search(x) and PCT.search(clean[-1]):
                        clean[-1] = x
                    else:
                        clean.append(x)
                out += clean
                if rc != 0 and rid not in ("sfc", "chkdsk"):
                    break
            ok = rc == 0
            job.update(state="done" if ok else "failed", rc=rc, ended=time.time(), output="\n".join(out[-80:]), pct=100 if ok else job.get("pct"))
            self.event("tools", "info" if ok else "warning", "%s %s" % (spec["title"], "finished" if ok else "failed (code %s)" % rc),
                       "", {"reboot": spec["reboot"]}, notify=spec.get("long", False) or not ok)
            if rid == "firewall_reset":
                fw = self.agent.modules.mods.get("firewall")
                if fw and fw.running:
                    fw._wake.set()
            if rid == "network_reset":
                web = self.agent.modules.mods.get("web")
                if web and web.running:            # re-point adapters at the filtering DNS
                    threading.Thread(target=self.agent.modules._restart_settings, args=(web,), daemon=True).start()
        except Exception as e:
            log.exception("repair %s", rid)
            job.update(state="failed", ended=time.time(), output="\n".join(out[-60:] + [str(e)]))

    def action(self, name, args):
        args = args or {}
        if name == "enable_sandbox":            # for "Run in nAV sandbox" (right-click menu)
            from modules import run
            r = run(["dism.exe", "/online", "/enable-feature", "/featurename:Containers-DisposableClientVM",
                     "/all", "/norestart", "/quiet"], timeout=900)
            if r.returncode not in (0, 3010):
                raise RuntimeError("Windows Sandbox can't be turned on here (needs Windows Pro, Enterprise or "
                                   "Education with virtualization enabled in the BIOS). dism code %d" % r.returncode)
            self.event("tools", "info", "Windows Sandbox turned on - restart Windows to use it")
            return {"ok": True, "reboot": True}
        if name == "tweak":
            t = next((x for x in TWEAKS if x["id"] == args.get("id")), None)
            if not t:
                raise ValueError("unknown setting")
            tweaks.apply(t, bool(args.get("on")))
            self.event("tools", "info", "%s: %s" % (t["title"], "on" if args.get("on") else "off"), "", {})
            return {"ok": True, "on": tweaks.is_on(t), "note": t.get("note", "")}
        if name == "restart_explorer":
            subprocess.run(["taskkill", "/f", "/im", "explorer.exe"], creationflags=NO_WINDOW, capture_output=True)
            time.sleep(1.5)
            # start it un-elevated through the shell's own launcher
            subprocess.Popen(["cmd", "/c", "start", "", "explorer.exe"], creationflags=NO_WINDOW)
            return {"ok": True}
        if name == "remove_copilot_app":
            from modules import ps
            out = ps("$p = Get-AppxPackage -Name 'Microsoft.Copilot*'; if ($p) { $p | Remove-AppxPackage; "
                     "'removed: ' + ($p.Name -join ', ') } else { 'not installed' }", timeout=300)
            self.event("tools", "info", "Copilot app: " + out.strip(), "", {})
            return {"ok": True, "result": out.strip()}
        if name == "run":
            rid = args.get("id")
            if rid not in REPAIRS:
                raise ValueError("unknown tool")
            with self.jlock:
                if any(j.get("state") == "running" for j in self.jobs.values()):
                    return {"ok": False, "error": "another tool is still running"}
                self.jobs[rid] = {"state": "running", "started": time.time(), "output": "", "pct": None}
            threading.Thread(target=self._run_job, args=(rid,), daemon=True, name="tool-" + rid).start()
            return {"ok": True}
        if name == "restart_pc":
            subprocess.Popen(["shutdown", "/r", "/t", "60", "/c", "nAV: restarting to finish network repair"],
                             creationflags=NO_WINDOW)
            return {"ok": True}
        if name == "cancel_restart":
            subprocess.Popen(["shutdown", "/a"], creationflags=NO_WINDOW)
            return {"ok": True}
        return super().action(name, args)
