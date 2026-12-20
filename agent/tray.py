"""System-tray icon + notifications (pystray)."""
import logging
import ctypes
import os
import threading
import webbrowser

import pystray
from PIL import Image, ImageDraw

import config

log = logging.getLogger("tray")


def shield(color):
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon([(32, 3), (58, 12), (56, 36), (32, 61), (8, 36), (6, 12)], fill=color)
    d.line([(20, 33), (29, 42), (45, 23)], fill="white", width=6)
    return img


def _ask(text):
    """Yes/No box on top of everything; returns 6 for Yes."""
    return ctypes.windll.user32.MessageBoxW(None, text, "nAV", 0x04 | 0x30 | 0x40000 | 0x10000)  # YESNO|WARNING|TOPMOST|SETFOREGROUND


GREEN, RED, AMBER = (10, 172, 35, 255), (220, 60, 61, 255), (241, 138, 89, 255)
_ICONS = {}


def state_icon(color):
    """nAV logo in the status colour (gui/nav-ok|warn|off.png); falls back to a drawn shield."""
    name = {GREEN: "ok", AMBER: "warn", RED: "off"}[color]
    if name not in _ICONS:
        try:
            _ICONS[name] = Image.open(os.path.join(str(config.ROOT), "gui", "nav-%s.png" % name)).convert("RGBA")
        except OSError:
            _ICONS[name] = shield(color)
    return _ICONS[name]


class Tray:
    def __init__(self, agent):
        self.agent = agent
        url = "http://127.0.0.1:%d" % agent.port
        self.icon = pystray.Icon("nAV", state_icon(GREEN), "nAV", menu=pystray.Menu(
            pystray.MenuItem("Open nAV", lambda: agent.open_app("--no-splash"), default=True),
            pystray.MenuItem("Open in browser", lambda: webbrowser.open(url)),
            pystray.MenuItem("Quick scan now", lambda: self._try(lambda: agent.jobs.start_scan("quick"))),
            pystray.MenuItem("Update signatures", lambda: agent.jobs.run_update()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Exclude from scanning", pystray.Menu(
                pystray.MenuItem("Folder or drive...", lambda: self._bg(lambda: self.exclude("folder"))),
                pystray.MenuItem("File...", lambda: self._bg(lambda: self.exclude("file"))),
            )),
            pystray.MenuItem("Pause protection", pystray.Menu(
                pystray.MenuItem("15 minutes", lambda: agent.rt.pause(15)),
                pystray.MenuItem("2 hours", lambda: agent.rt.pause(120)),
                pystray.MenuItem("4 hours", lambda: agent.rt.pause(240)),
                pystray.MenuItem("24 hours", lambda: agent.rt.pause(1440)),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Turn off until I turn it on", lambda: self._bg(self.turn_off)),
            ), visible=lambda i: agent.rt.active),
            pystray.MenuItem("Resume protection", lambda: agent.resume(),
                             visible=lambda i: not agent.rt.active),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Exit nAV agent", lambda: agent.shutdown()),
        ))

    def _bg(self, fn):
        threading.Thread(target=lambda: self._try(fn), daemon=True).start()

    def exclude(self, kind):
        """Windows' own picker, then the same checks as Settings > Exclusions."""
        import exclusions
        path = exclusions.pick(kind)
        if not path:
            return
        r = exclusions.add(path, "all", "added from the tray")
        if r.get("confirm"):
            if _ask(r["confirm"] + "\n\nExclude it anyway?") != 6:        # IDYES
                return
            r = exclusions.add(path, "all", "added from the tray", force=True)
        if r.get("ok"):
            self.agent.rt.recent.clear()
            if self.agent.driver:
                self.agent.driver.cache.clear()
            self.notify("Excluded from scanning", path)

    def turn_off(self):
        if _ask("Turn off real-time protection?\n\nnAV stops checking files until you choose Resume protection.") == 6:
            self.agent.modules.set_enabled("realtime", False)

    def _try(self, fn):
        try:
            fn()
        except Exception as e:
            self.notify("nAV", str(e))

    def notify(self, title, msg):
        try:
            self.icon.notify(msg[:250], title[:60])
        except Exception:
            log.exception("notify")

    def refresh(self, protected, threats_today):
        self.icon.icon = state_icon(GREEN if protected else RED if not self.agent.rt.enabled else AMBER)
        self.icon.title = "nAV - " + ("protected" if protected else "real-time protection OFF") + \
            (" - %d threat(s) today" % threats_today if threats_today else "")
        self.icon.update_menu()

    def run(self):
        self.icon.run()

    def stop(self):
        self.icon.stop()
