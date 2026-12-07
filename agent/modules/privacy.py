"""Privacy Controls.

* Windows privacy settings: advertising ID, third-party content in Start / lock screen /
  notifications, diagnostic-data personalisation, Settings suggestions, web results in search,
  plus activity history, telemetry, Recall, cloud clipboard, language list, typing data.
  Shown as "Allow ..." switches (off = private); "Disable all" turns every one off.
* Remote access programs: finds remote-desktop tools (AnyDesk, RustDesk, TeamViewer, ...) installed
  or running - the favourite tool of tech-support scammers - and alerts when one is found or starts.
* Webcam monitoring: lists every app that used the camera (from Windows' own consent store),
  shows which one is using it right now, alerts when an app turns it on, and lets you deny access.
"""
import json
import logging
import os
import re
import threading
import time
import winreg

import psutil

import tweaks
from modules import Module, module_dir

log = logging.getLogger("privacy")
H, L = tweaks.HKCU, tweaks.HKLM
CDM = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
ADV = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
CAM = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"

# each tweak: values = (hive, key, name, value when PRIVATE, value when allowed / None = delete)
PRIVACY = [
    {"id": "ad_id", "group": "Advertising and tracking", "title": "Allow third-party apps to use your Advertising ID",
     "desc": "Limit personalized apps and reduce data sharing",
     "values": [(H, r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0, 1)]},
    {"id": "start_content", "group": "Advertising and tracking", "title": "Allow third-party content on your Start menu",
     "desc": "Prevent distracting content on the Start menu",
     "values": [(H, CDM, "SystemPaneSuggestionsEnabled", 0, 1), (H, CDM, "SubscribedContent-338388Enabled", 0, 1),
                (H, CDM, "SilentInstalledAppsEnabled", 0, 1), (H, ADV, "Start_IrisRecommendations", 0, 1)]},
    {"id": "lock_content", "group": "Advertising and tracking", "title": "Allow third-party content on your lock screen",
     "desc": "Prevent distracting content on the lock screen",
     "values": [(H, CDM, "RotatingLockScreenOverlayEnabled", 0, 1), (H, CDM, "SubscribedContent-338387Enabled", 0, 1)]},
    {"id": "notif_ads", "group": "Advertising and tracking", "title": "Allow Windows to show you ads in notifications",
     "desc": "Prevent distracting content in Windows notifications",
     "values": [(H, CDM, "SubscribedContent-338389Enabled", 0, 1), (H, CDM, "SubscribedContent-310093Enabled", 0, 1),
                (H, r"Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement", "ScoobeSystemSettingEnabled", 0, 1)]},
    {"id": "tailored", "group": "Windows privacy", "title": "Allow Microsoft to use Windows diagnostic data",
     "desc": "Diagnostic data used to personalize your Windows experience",
     "values": [(H, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 0, 1)]},
    {"id": "settings_sugg", "group": "Windows privacy", "title": "Allow Windows to show you suggestions in the Settings app",
     "desc": "Prevent suggested content in Windows Settings",
     "values": [(H, CDM, "SubscribedContent-338393Enabled", 0, 1), (H, CDM, "SubscribedContent-353694Enabled", 0, 1),
                (H, CDM, "SubscribedContent-353696Enabled", 0, 1)]},
    {"id": "web_search", "group": "Windows privacy",
     "title": "Allow web search apps to show results in Start Menu or Taskbar Search",
     "desc": "Prevent search results from Bing or other apps in Start/Taskbar Search",
     "values": [(H, r"Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled", 0, 1),
                (H, r"Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", 1, None)]},
    {"id": "activity", "group": "More Windows privacy", "title": "Allow Windows to collect your activity history",
     "desc": "The apps, files and sites you used are recorded and can be sent to Microsoft",
     "values": [(L, r"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", 0, None),
                (L, r"SOFTWARE\Policies\Microsoft\Windows\System", "UploadUserActivities", 0, None)]},
    {"id": "telemetry", "group": "More Windows privacy", "title": "Allow optional diagnostic data (telemetry)",
     "desc": "Off = Windows sends only the required minimum your edition allows",
     "values": [(L, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 1, None),
                (L, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "DoNotShowFeedbackNotifications", 1, None)]},
    {"id": "recall", "group": "More Windows privacy", "title": "Allow Recall snapshots",
     "desc": "Windows AI 'Recall' screenshots everything you do (Copilot+ PCs)",
     "values": [(H, r"Software\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1, None),
                (L, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1, None)]},
    {"id": "clipboard", "group": "More Windows privacy", "title": "Allow clipboard sync to the cloud",
     "desc": "Copied passwords and text leave this PC",
     "values": [(L, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowCrossDeviceClipboard", 0, None)]},
    {"id": "lang", "group": "More Windows privacy", "title": "Allow websites to read your language list",
     "desc": "One more fingerprinting signal for websites",
     "values": [(H, r"Control Panel\International\User Profile", "HttpAcceptLanguageOptOut", 1, None)]},
    {"id": "typing", "group": "More Windows privacy", "title": "Allow sending typing and inking data",
     "desc": "What you type and write is sent to Microsoft to improve recognition",
     "values": [(H, r"Software\Microsoft\Input\TIPC", "Enabled", 0, 1),
                (H, r"Software\Microsoft\InputPersonalization", "RestrictImplicitTextCollection", 1, 0),
                (H, r"Software\Microsoft\InputPersonalization", "RestrictImplicitInkCollection", 1, 0)]},
]

# id, name, publisher, process names, installed-program name pattern
REMOTE = [
    ("anydesk", "AnyDesk", "AnyDesk Software GmbH", ["anydesk.exe"], r"^anydesk"),
    ("rustdesk", "RustDesk", "Purslane Tech Pte. Ltd.", ["rustdesk.exe"], r"^rustdesk"),
    ("teamviewer", "TeamViewer", "TeamViewer Germany GmbH", ["teamviewer.exe", "teamviewer_service.exe"], r"^teamviewer"),
    ("chrome_rd", "Chrome Remote Desktop", "Google LLC", ["remoting_host.exe"], r"chrome remote desktop"),
    ("screenconnect", "ScreenConnect (ConnectWise)", "ConnectWise", ["screenconnect.clientservice.exe",
     "screenconnect.windowsclient.exe"], r"screenconnect|connectwise control"),
    ("splashtop", "Splashtop", "Splashtop Inc.", ["srservice.exe", "srstreamer.exe"], r"^splashtop"),
    ("ultraviewer", "UltraViewer", "DucFabulous", ["ultraviewer_desktop.exe", "ultraviewer_service.exe"], r"^ultraviewer"),
    ("aeroadmin", "AeroAdmin", "AeroAdmin", ["aeroadmin.exe"], r"^aeroadmin"),
    ("ammyy", "Ammyy Admin", "Ammyy", ["aa_v3.exe", "ammyy_admin.exe"], r"^ammyy"),
    ("supremo", "Supremo", "Nanosystems S.r.l.", ["supremo.exe", "supremoservice.exe"], r"^supremo"),
    ("remotepc", "RemotePC", "IDrive Inc.", ["remotepcservice.exe", "remotepcdesktop.exe"], r"^remotepc"),
    ("logmein", "LogMeIn", "GoTo", ["logmein.exe", "lmiguardiansvc.exe"], r"^logmein"),
    ("goto", "GoTo Resolve / GoToAssist", "GoTo", ["gotoassist.exe"], r"goto ?resolve|gotoassist"),
    ("radmin", "Radmin Server", "Famatech", ["rserver3.exe"], r"^radmin server"),
    ("vnc", "VNC server", "RealVNC / TightVNC / UltraVNC", ["winvnc.exe", "winvnc4.exe", "tvnserver.exe", "vncserver.exe"],
     r"vnc server|tightvnc|ultravnc|tigervnc"),
    ("dwservice", "DWService (DWAgent)", "DWSNET OÜ", ["dwagent.exe", "dwagsvc.exe"], r"^dwagent"),
    ("atera", "Atera Agent", "Atera Networks", ["ateraagent.exe"], r"^ateraagent|^atera agent"),
    ("meshagent", "MeshCentral agent", "MeshCentral", ["meshagent.exe"], r"^mesh ?agent"),
    ("netsupport", "NetSupport Manager", "NetSupport Ltd", [], r"^netsupport"),
    ("todesk", "ToDesk", "ToDesk", ["todesk.exe", "todesk_service.exe"], r"^todesk"),
    ("hoptodesk", "HopToDesk", "HopToDesk", ["hoptodesk.exe"], r"^hoptodesk"),
    ("zoho_assist", "Zoho Assist", "Zoho Corporation", [], r"^zoho assist"),
    ("parsec", "Parsec", "Unity Technologies", ["parsecd.exe"], r"^parsec"),
]


def _filetime(v):
    return (v / 1e7 - 11644473600) if v else 0


def _values(k):
    out, j = {}, 0
    while True:
        try:
            n, v, _ = winreg.EnumValue(k, j)
        except OSError:
            return out
        out[n] = v
        j += 1


def _subkeys(k):
    i = 0
    while True:
        try:
            yield winreg.EnumKey(k, i)
        except OSError:
            return
        i += 1


def _read(hive, key):
    try:
        with winreg.OpenKey(hive, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return _values(k), list(_subkeys(k))
    except OSError:
        return {}, []


def webcam_apps():
    """Apps in Windows' camera consent store (current user + system services)."""
    apps = []
    root_vals, subs = _read(H, CAM)
    np_vals, np_subs = _read(H, CAM + r"\NonPackaged")
    for hive, base, names, packaged in ((H, CAM, [s for s in subs if s != "NonPackaged"], True),
                                        (H, CAM + r"\NonPackaged", np_subs, False),
                                        (L, CAM + r"\NonPackaged", _read(L, CAM + r"\NonPackaged")[1], False)):
        for s in names:
            v = _read(hive, base + "\\" + s)[0]
            start, stop = _filetime(v.get("LastUsedTimeStart")), _filetime(v.get("LastUsedTimeStop"))
            if packaged:
                name = re.sub(r"_[a-z0-9]{13}$", "", s).split(".")[-1]
                allow = v.get("Value", root_vals.get("Value", "Allow"))
            else:
                name = os.path.basename(s.replace("#", "\\"))
                allow = np_vals.get("Value", "Allow")
            apps.append({"key": s, "name": name, "path": "" if packaged else s.replace("#", "\\"),
                         "packaged": packaged, "system": hive == L, "access": allow,
                         "last_used": start, "in_use": bool(start and start > stop)})
    # one row per program (Discord leaves an entry per version) - keep the newest
    best = {}
    for a in apps:
        k = (a["packaged"], a["name"].lower())
        if k not in best or a["last_used"] > best[k]["last_used"]:
            best[k] = a
    out = sorted(best.values(), key=lambda a: (not a["in_use"], -a["last_used"], a["name"].lower()))
    return {"apps": out, "camera": root_vals.get("Value", "Allow"), "desktop": np_vals.get("Value", "Allow")}


def _set_value(key, val):
    with winreg.CreateKeyEx(H, key, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
        winreg.SetValueEx(k, "Value", 0, winreg.REG_SZ, val)


def remote_found(inventory, procs):
    """procs: {lower exe name: [pids]}"""
    found = []
    for rid, name, pub, exes, pat in REMOTE:
        inst = next((a for a in inventory if re.search(pat, a["name"], re.I)), None)
        pids = [p for e in exes for p in procs.get(e, [])]
        if inst or pids:
            found.append({"id": rid, "name": name, "publisher": (inst or {}).get("publisher") or pub,
                          "installed": bool(inst), "version": (inst or {}).get("version", ""),
                          "program": (inst or {}).get("name", ""), "running": pids})
    return found


class PrivacyControls(Module):
    id = "privacy"
    name = "Privacy Controls"
    summary = ("Turn off Windows ads, tracking and suggestions in one place, get alerted about remote-access "
               "programs (AnyDesk, RustDesk, TeamViewer...) and see which apps use your webcam.")
    notify_category = "privacy"

    def __init__(self, agent):
        super().__init__(agent)
        self.stop_ev = threading.Event()
        self.state_path = module_dir("privacy") / "state.json"
        try:
            self.state = json.loads(self.state_path.read_text("utf-8"))
        except (OSError, ValueError):
            self.state = {}
        self.state.setdefault("remote_seen", [])
        self.remote, self.inv_t, self.inv = [], 0, []
        self.cam_live = set()

    def _save(self):
        self.state_path.write_text(json.dumps(self.state), "utf-8")

    # ---- loop: remote programs every 5 s (inventory every 10 min), webcam every 3 s
    def _loop(self):
        first, last_remote = True, 0
        while not self.stop_ev.is_set():
            c = self.cfg()
            try:
                if c.get("remote_monitor", True) and time.time() - last_remote >= 5:
                    last_remote = time.time()
                    self._check_remote(c, quiet=first)
                if c.get("webcam_monitor"):
                    self._check_cam(quiet=first)
                first = False
            except Exception:
                log.exception("privacy loop")
            self.stop_ev.wait(3)

    def _check_remote(self, c, quiet=False):
        if time.time() - self.inv_t > 600:
            from modules.patch import inventory
            self.inv, self.inv_t = inventory(), time.time()
        procs = {}
        for p in psutil.process_iter(["name"]):        # ponytail: 5 s poll; procmon hook if instant alerts matter
            procs.setdefault((p.info["name"] or "").lower(), []).append(p.pid)
        old = {r["id"]: r for r in self.remote}
        self.remote = remote_found(self.inv, procs)
        off = set(c.get("remote_alert_off", []))
        for r in self.remote:
            if r["id"] in off:
                continue
            if r["id"] not in self.state["remote_seen"]:
                self.state["remote_seen"].append(r["id"])
                self._save()
                self._alert("Remote access program found: %s" % r["name"],
                            "Publisher: %s. Anyone with its ID and password can control this PC - remove it "
                            "if you don't use it." % r["publisher"], r["id"])
            elif r["running"] and not (old.get(r["id"]) or {}).get("running") and not quiet:
                self._alert("%s is running" % r["name"],
                            "Someone may be able to see or control this PC. If you didn't start it, stop it "
                            "in nAV > Privacy Controls.", r["id"])

    def _alert(self, title, msg, what):
        import actions
        self.event("privacy", "warning", title, "", {"about": what, "message": msg})
        actions.notify(title, msg, "privacy", "warning")

    def _check_cam(self, quiet=False):
        live = {a["key"]: a for a in webcam_apps()["apps"] if a["in_use"]}
        for k in set(live) - self.cam_live:
            if not quiet:
                a = live[k]
                self._alert("%s is using your webcam" % a["name"], a["path"] or "Store app", a["key"])
        self.cam_live = set(live)

    def start(self):
        self.stop_ev.clear()
        threading.Thread(target=self._loop, daemon=True, name="privacy").start()

    def stop(self):
        self.stop_ev.set()

    def on_settings(self):
        self.cam_live = set()

    def status(self):
        c = self.cfg()
        off = set(c.get("remote_alert_off", []))
        rows = [dict(r, alert=r["id"] not in off) for r in self.remote]
        return {"privacy": [dict(p, on=None if p["on"] is None else not p["on"]) for p in tweaks.describe(PRIVACY)],
                "remote": rows, "webcam": webcam_apps()}

    def action(self, name, args):
        args = args or {}
        if name == "privacy":                    # on = "allow" switch
            t = next((x for x in PRIVACY if x["id"] == args.get("id")), None)
            if not t:
                raise ValueError("unknown setting")
            tweaks.apply(t, not args.get("on"))
            return {"ok": True}
        if name == "privacy_all":
            failed = []
            for t in PRIVACY:
                try:
                    tweaks.apply(t, True)
                except Exception:
                    log.exception("privacy %s", t["id"])
                    failed.append(t["title"])
            self.event("privacy", "info", "Privacy-impacting features turned off (%d settings)" % len(PRIVACY))
            return {"ok": not failed, "failed": failed}
        if name == "remote_alert":
            off = set(self.cfg().get("remote_alert_off", []))
            (off.discard if args.get("on") else off.add)(args.get("id"))
            self.save_cfg({"remote_alert_off": sorted(off)})
            return {"ok": True}
        if name == "remote_stop":
            r = next((x for x in self.remote if x["id"] == args.get("id")), None)
            killed = 0
            for pid in (r or {}).get("running", []):
                try:
                    psutil.Process(pid).kill()
                    killed += 1
                except psutil.Error:
                    pass
            self.event("privacy", "info", "Stopped %s" % (r or {}).get("name", "?"), "", {"killed": killed})
            self.remote = [dict(x, running=[]) if x is r else x for x in self.remote]
            return {"ok": True, "killed": killed}
        if name == "remote_uninstall":
            r = next((x for x in self.remote if x["id"] == args.get("id")), None)
            app = next((a for a in self.inv if r and a["name"] == r["program"]), None)
            if not app:
                raise ValueError("not installed (portable copy?) - stop it and delete the file")
            self.inv_t = 0
            return self.agent.modules.get("patch").action("uninstall", {"name": app["name"], "version": app["version"]})
        if name == "cam_app":                    # packaged apps only - Windows has no per-app switch for desktop apps
            key = args.get("key", "")
            if not key or "\\" in key or key == "NonPackaged":
                raise ValueError("bad app")
            _set_value(CAM + "\\" + key, "Allow" if args.get("allow") else "Deny")
            return {"ok": True}
        if name == "cam_global":                 # scope: camera (all apps) | desktop (desktop apps)
            _set_value(CAM if args.get("scope") == "camera" else CAM + r"\NonPackaged",
                       "Allow" if args.get("allow") else "Deny")
            return {"ok": True}
        if name == "cam_stop":
            target = os.path.normcase(args.get("path", ""))
            n = 0
            for p in psutil.process_iter(["exe"]):
                if target and os.path.normcase(p.info["exe"] or "") == target:
                    try:
                        p.kill()
                        n += 1
                    except psutil.Error:
                        pass
            return {"ok": True, "killed": n}
        return super().action(name, args)
