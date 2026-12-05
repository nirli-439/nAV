"""System-tray icon + notifications (pystray)."""
import logging
import webbrowser

import pystray
from PIL import Image, ImageDraw

log = logging.getLogger("tray")


def shield(color):
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon([(32, 3), (58, 12), (56, 36), (32, 61), (8, 36), (6, 12)], fill=color)
    d.line([(20, 33), (29, 42), (45, 23)], fill="white", width=6)
    return img


GREEN, RED, AMBER = (10, 172, 35, 255), (220, 60, 61, 255), (241, 138, 89, 255)


class Tray:
    def __init__(self, agent):
        self.agent = agent
        url = "http://127.0.0.1:%d" % agent.port
        self.icon = pystray.Icon("nAV", shield(GREEN), "nAV", menu=pystray.Menu(
            pystray.MenuItem("Open dashboard", lambda: webbrowser.open(url), default=True),
            pystray.MenuItem("Quick scan now", lambda: self._try(lambda: agent.jobs.start_scan("quick"))),
            pystray.MenuItem("Update signatures", lambda: agent.jobs.run_update()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Pause protection 15 min", lambda: agent.rt.pause(15),
                             visible=lambda i: agent.rt.active),
            pystray.MenuItem("Resume protection", lambda: agent.resume(),
                             visible=lambda i: not agent.rt.active),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Exit nAV agent", lambda: agent.shutdown()),
        ))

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
        self.icon.icon = shield(GREEN if protected else RED if not self.agent.rt.enabled else AMBER)
        self.icon.title = "nAV - " + ("protected" if protected else "real-time protection OFF") + \
            (" - %d threat(s) today" % threats_today if threats_today else "")
        self.icon.update_menu()

    def run(self):
        self.icon.run()

    def stop(self):
        self.icon.stop()
