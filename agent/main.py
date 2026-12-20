r"""nAV agent - real-time protection, scheduled scans, signature updates,
quarantine, dashboard and tray icon in one process (scans run in worker processes).

Start:  pythonw agent\main.py           (installed as a logon task by install.ps1)
Flags:  --no-tray  --no-browser
"""
import ctypes
import logging
import logging.handlers
import os
import sys
import threading
import time
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402

def _log_handler():
    for folder in (config.LOG_DIR, os.environ.get("TEMP", ".")):
        try:
            return logging.handlers.RotatingFileHandler(os.path.join(folder, "agent.log"), maxBytes=5 << 20,
                                                        backupCount=3, encoding="utf-8")
        except OSError:
            continue
    return logging.NullHandler()


logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    handlers=[_log_handler()] + ([logging.StreamHandler()] if sys.stdout and sys.stdout.isatty() else []))
log = logging.getLogger("agent")

# native crashes (heap corruption, access violations) -> Python tracebacks of every thread
try:
    import faulthandler
    _fatal_log = open(os.path.join(str(config.LOG_DIR), "agent-fatal.log"), "a", encoding="utf-8")
    _fatal_log.write("\n=== agent start %s pid %d ===\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), os.getpid()))
    _fatal_log.flush()
    faulthandler.enable(file=_fatal_log, all_threads=True)
except Exception:
    pass

import win32event  # noqa: E402
import winerror  # noqa: E402
import win32api  # noqa: E402

import actions  # noqa: E402
import appupdate  # noqa: E402
import jobs  # noqa: E402
import pool  # noqa: E402
import procmon  # noqa: E402
import realtime  # noqa: E402
import store  # noqa: E402
import updater  # noqa: E402
import web  # noqa: E402
import modules  # noqa: E402
import levels  # noqa: E402
from modules.core import MalwareModule, RealTimeModule  # noqa: E402
from modules.exploit import ExploitProtection  # noqa: E402
from modules.ransomware import RansomwareProtection  # noqa: E402
from modules.vpn import VPN  # noqa: E402
from modules.webprot import WebProtection  # noqa: E402
from modules.patch import PatchManagement  # noqa: E402
from modules.firewall import Firewall  # noqa: E402
from modules.tools import SystemTools  # noqa: E402
from modules.identity import IdentityProtection  # noqa: E402
from modules.privacy import PrivacyControls  # noqa: E402
from modules.regdefender import RegistryDefender  # noqa: E402
from modules.aidefense import AIDefence  # noqa: E402
from modules.soc import SocAnalyst  # noqa: E402
from modules.changes import ChangeTracker  # noqa: E402
from modules.winsec import WindowsSecurity  # noqa: E402

MODULES = [SocAnalyst, RealTimeModule, MalwareModule, WindowsSecurity, WebProtection, Firewall, RansomwareProtection, ExploitProtection,
           PatchManagement, RegistryDefender, ChangeTracker, IdentityProtection, PrivacyControls, AIDefence, SystemTools, VPN]


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class Agent:
    def __init__(self, tray=True):
        self.started = time.time()
        cfg = config.load()
        self.port = cfg["web"]["port"]
        self.admin = is_admin()
        # real-time file checks: one warm engine copy (~150 MB each),
        # a second starts only while the first is busy and exits after a minute idle
        self.rt_pool = pool.WorkerPool("rt", 2, self.worker_init, idle_timeout=60, keep_warm=1)
        self.scan_pool = pool.WorkerPool("scan", 2, self.worker_init, idle_timeout=60,
                                         background=True)     # low CPU / disk priority; freed between scans
        self.rt = realtime.RealTime(self.rt_pool)
        self.jobs = jobs.Jobs(self.scan_pool, self.rt, self.reload_engine)
        self.appupdate = appupdate.AppUpdater()
        self.rt.on_new_drive = lambda root: self._safe(
            lambda: self.jobs.start_scan("usb", [root]) if self.modules.mods["malware"].enabled() else None)
        self.proc = procmon.ProcMon(self.rt)
        # driver pre-execution checks get their own warm worker: they must answer within 2.5 s
        self.exec_pool = pool.WorkerPool("exec", 2, self.worker_init, idle_timeout=60, keep_warm=1)
        self.driver = None
        if self.admin:
            import driverclient
            self.driver = driverclient.DriverClient(self.exec_pool, self.rt)
        self.tray = None
        if tray:
            import tray as traymod
            self.tray = traymod.Tray(self)
            actions.notify_cb = self.tray.notify
        # small native Windows notifications (no extra WebView2 process per pop-up);
        # nAV's own window is kept only for real detections (alert_cb)
        actions.alert_cb = lambda since: launch_app("--alert", "%.3f" % since)
        self.modules = modules.Manager(self, MODULES)
        self.web = web.serve(self, self.port)
        self.proc.start()
        self.modules.start_enabled()
        store.add_event("info", "info", "nAV agent started%s" % ("" if self.admin else " (NOT elevated)"), "", "agent")
        threading.Thread(target=self._status_loop, daemon=True).start()
        self.appupdate.start(busy=lambda: bool((self.jobs.progress() or {}).get("state") == "running"))

    def _safe(self, fn):
        try:
            fn()
        except Exception as e:
            log.warning("%s", e)

    def worker_init(self):
        cfg = config.load()
        return {"db": str(config.active_db()),
                "signers": cfg.get("trusted_signers", []),
                "exclude_paths": [],          # real-time exclusions are applied by the agent
                "allow_sha256": [a["sha256"] for a in store.allowlist()]}

    def reload_engine(self):
        self.rt_pool.reload()
        self.scan_pool.reload()
        self.exec_pool.reload()
        if self.driver:
            self.driver.cache.clear()
        self.rt.recent.clear()

    def apply_config_async(self):
        threading.Thread(target=self._safe, args=(self.apply_config,), daemon=True, name="apply-config").start()

    def apply_config(self):
        self.rt.reload_config()
        self.rt.restart()
        self.reload_engine()

    def resume(self):
        self.rt.paused_until = 0
        if not self.rt.enabled:
            self.modules.set_enabled("realtime", True)      # also undoes "Turn off" from the tray

    def open_app(self, *args):
        launch_app(*args)

    def state_driver(self):
        return dict(driver_status(), **(self.driver.status() if self.driver else {}))

    def state_signatures(self):
        return {"db": str(config.active_db()), "status": updater.read_status() or {},
                "is_fallback": config.current_db() is None}

    def posture(self):
        m = self.modules.mods.get("winsec")
        try:
            return m.posture() if m and m.running else None
        except Exception:
            return None

    def coverage(self):
        """What real-time protection watches and what is left out (Watched & Excluded page, Overview tiles)."""
        import exclusions
        c = self.rt.cfg if getattr(self.rt, "cfg", None) else config.load()["realtime"]
        mine = exclusions.items()
        return {"watch_paths": list(c.get("watch_paths", [])), "watch_removable": bool(c.get("watch_removable")),
                "excluded": len(mine), "excluded_scan": sum(1 for i in mine if i.get("scope") in ("all", "scan")),
                "excluded_watch": sum(1 for i in mine if i.get("scope") in ("all", "watch")),
                "builtin": len(c.get("exclude_paths", []))}

    def state(self):
        up = updater.read_status() or {}
        today = store.counters(1).get(time.strftime("%Y-%m-%d"), {})
        return {
            "version": appupdate.current_version(), "app_update_available": self.appupdate.status()["available"], "admin": self.admin, "uptime": time.time() - self.started,
            "realtime": {"enabled": self.rt.enabled, "active": self.rt.active,
                         "paused_until": self.rt.paused_until, "watching": sorted(p for p, w in self.rt.watchers.items() if w.is_alive()),
                         "watch_failed": sorted(p for p, w in self.rt.watchers.items() if not w.is_alive()),
                         "drives": sorted(self.rt.drives), "queue": self.rt.q.qsize(),
                         "pending": len(self.rt.pending), "stats": self.rt.stats,
                         "process_monitor": self.proc.is_alive(), "processes_seen": self.proc.seen},
            "signatures": {"db": str(config.active_db()), "status": up,
                           "is_fallback": config.current_db() is None},
            "update": {k: v for k, v in self.jobs.update_state.items() if k != "last"},
            "scan": self.jobs.progress(),
            "today": today,
            "quarantine_count": len(actions.quarantine_list()),
            "allowlist_count": len(store.allowlist()),
            "coverage": self.coverage(),
            "driver": self.state_driver(),
            "modules": self.modules.summary(),
            "posture": self.posture(),
            "notifications_unread": store.unread_notifications(),
            "level": levels.detect(),
        }

    def _status_loop(self):
        was_active, stale_day = self.rt.active, ""
        while True:
            time.sleep(5)
            try:
                active = self.rt.active
                if active and not was_active and self.rt.enabled:
                    actions.notify("Protection resumed", "Real-time protection is active again.", "protection", "info")
                was_active = active
                fin = (updater.read_status() or {}).get("finished") or 0
                today_s = time.strftime("%Y-%m-%d")
                if fin and time.time() - fin > 3 * 86400 and stale_day != today_s:
                    stale_day = today_s
                    actions.notify("Signatures are out of date",
                                   "Last successful update %d days ago - check your internet connection." %
                                   int((time.time() - fin) / 86400), "updates", "warning")
            except Exception:
                log.exception("status loop")
            if self.tray:
                try:
                    today = store.counters(1).get(time.strftime("%Y-%m-%d"), {})
                    self.tray.refresh(self.rt.active, today.get("threats", 0))
                except Exception:
                    pass

    def shutdown(self):
        log.info("shutting down")
        store.add_event("info", "warning", "nAV agent stopped by user", "", "agent")
        self.rt.stop("stopped (agent exit)")
        try:
            self.modules.stop_all()
        except Exception:
            log.exception("module shutdown")
        self.rt_pool.shutdown()
        self.scan_pool.shutdown()
        self.exec_pool.shutdown()
        if self.tray:
            self.tray.stop()
        os._exit(0)


def _has_webview():
    import importlib.util
    try:
        return importlib.util.find_spec("webview") is not None
    except Exception:
        return False


def launch_app(*args):
    """Start the nAV app window / splash (agent/app.py) as a separate process."""
    import subprocess
    exe = pool.python_exe()
    try:
        subprocess.Popen([exe, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py")] + list(args),
                         creationflags=0x08000000, close_fds=True)
    except OSError:
        log.exception("could not start the app window")


def driver_status():
    """Kernel minifilter (optional) - reported by fltmc when installed."""
    try:
        import subprocess
        out = subprocess.run(["fltmc", "filters"], capture_output=True, text=True, timeout=5,
                             creationflags=0x08000000).stdout
        return {"loaded": "nAVFlt" in out}
    except Exception:
        return {"loaded": False}


def main():
    name = "Global\\nAVAgent"
    if os.environ.get("AKAV_DATA"):          # dev / test instance next to the installed one
        import hashlib
        name = "Local\\nAVAgent-" + hashlib.sha1(str(config.DATA_DIR).lower().encode()).hexdigest()[:10]
    mutex = win32event.CreateMutex(None, False, name)
    if win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS:
        if "--no-browser" not in sys.argv:
            webbrowser.open("http://127.0.0.1:%d" % config.load()["web"]["port"])
        return
    if "--boot" in sys.argv and config.load().get("ui", {}).get("splash_on_startup", True):
        launch_app("--splash-only")          # splash while the agent starts up at logon
    agent = Agent(tray="--no-tray" not in sys.argv)
    log.info("agent up (admin=%s) dashboard http://127.0.0.1:%d", agent.admin, agent.port)
    if "--open" in sys.argv:
        webbrowser.open("http://127.0.0.1:%d" % agent.port)
    if agent.tray:
        agent.tray.run()           # blocks on main thread
    else:
        while True:
            time.sleep(3600)
    _ = mutex


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback
        tb = traceback.format_exc()
        log.critical("agent crashed:\n%s", tb)
        try:
            with open(os.path.join(os.environ.get("TEMP", "."), "nav-crash.log"), "a", encoding="utf-8") as f:
                f.write(time.ctime() + "\n" + tb + "\n")
        except OSError:
            pass
        raise
