r"""nAV desktop app: splash screen + main window (the Start-menu / desktop shortcut target).

  app.py                 splash while connecting, then the nAV window
  app.py --no-splash     window only (tray "Open nAV")
  app.py --splash-only   startup splash shown at logon while the agent starts
"""
import ctypes
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402

PORT = config.load()["web"]["port"]
URL = "http://127.0.0.1:%d/" % PORT
ICON = os.path.join(str(config.ROOT), "gui", "nav.ico")
LOGO = os.path.join(str(config.ROOT), "gui", "nav.png")
APP_ID = "nirhl.nAV"
VERSION = "0.5"
TITLE = "nAV"
MOD_NAMES = {"realtime": "Real-Time Protection", "malware": "Malware Protection", "web": "Web Protection",
             "ransomware": "Ransomware Protection", "exploit": "Exploit Protection", "vpn": "VPN"}
NO_WINDOW = 0x08000000
user32 = ctypes.windll.user32


def get_state(timeout=1.5):
    try:
        with urllib.request.urlopen(URL + "api/state", timeout=timeout) as r:
            return json.loads(r.read())
    except Exception:
        return None


def start_agent():
    try:
        subprocess.Popen(["schtasks", "/run", "/tn", "nAV Agent"], creationflags=NO_WINDOW,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def describe(st):
    """-> (status text, ready?)"""
    if not st:
        return "Starting nAV protection...", False
    mods = st.get("modules") or {}
    busy = [k for k, v in mods.items() if v.get("busy") or (v.get("enabled") and not v.get("running") and not v.get("error"))]
    if busy:
        return "Starting %s..." % MOD_NAMES.get(busy[0], busy[0]), False
    sig = ((st.get("signatures") or {}).get("status") or {}).get("stats") or {}
    rt = st.get("realtime") or {}
    if not rt.get("stats", {}).get("started") and not rt.get("enabled"):
        return "Real-time protection is off", True
    on = sum(1 for v in mods.values() if v.get("running"))
    return ("Protected  -  %s signatures  -  %d modules on" % (format(sig.get("total", 0), ","), on)
            if rt.get("active") else "Protection paused"), True


# ---------------------------------------------------------------- splash
def splash(boot=False):
    import tkinter as tk
    from PIL import Image, ImageTk
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    root = tk.Tk()
    root.withdraw()
    sc = root.winfo_fpixels("1i") / 96.0
    W, H = int(520 * sc), int(300 * sc)
    KEY, BG, BORDER = "#010203", "#12151a", "#2a2f37"
    root.overrideredirect(True)
    root.attributes("-topmost", True)
    root.configure(bg=KEY)
    root.attributes("-transparentcolor", KEY)
    root.attributes("-alpha", 0.0)
    x = (root.winfo_screenwidth() - W) // 2
    y = (root.winfo_screenheight() - H) // 2
    root.geometry("%dx%d+%d+%d" % (W, H, x, y))
    try:
        root.iconbitmap(ICON)
    except Exception:
        pass
    c = tk.Canvas(root, width=W, height=H, bg=KEY, highlightthickness=0)
    c.pack()
    r = int(18 * sc)

    def rrect(x1, y1, x2, y2, rad, **kw):
        pts = [x1 + rad, y1, x2 - rad, y1, x2, y1, x2, y1 + rad, x2, y2 - rad, x2, y2, x2 - rad, y2,
               x1 + rad, y2, x1, y2, x1, y2 - rad, x1, y1 + rad, x1, y1]
        return c.create_polygon(pts, smooth=True, **kw)

    rrect(1, 1, W - 2, H - 2, r, fill=BG, outline=BORDER, width=max(1, int(sc)))
    img = ImageTk.PhotoImage(Image.open(LOGO).resize((int(104 * sc), int(104 * sc)), Image.LANCZOS))
    c.create_image(int(92 * sc), int(118 * sc), image=img)
    c.create_text(int(168 * sc), int(92 * sc), text="nAV", anchor="w", fill="#ffffff",
                  font=("Segoe UI Semibold", 30))
    c.create_text(int(170 * sc), int(136 * sc), text="Personal Antivirus", anchor="w", fill="#9aa3ad",
                  font=("Segoe UI", 12))
    status = c.create_text(int(36 * sc), int(220 * sc), text="Starting...", anchor="w", fill="#d5d9de",
                           font=("Segoe UI", 10))
    c.create_text(W - int(24 * sc), H - int(20 * sc), text="by nir-hl  -  v%s" % VERSION, anchor="e",
                  fill="#5f6873", font=("Segoe UI", 8))
    bx1, by, bx2 = int(36 * sc), int(244 * sc), W - int(36 * sc)
    c.create_line(bx1, by, bx2, by, fill="#262b33", width=int(4 * sc), capstyle="round")
    seg = c.create_line(bx1, by, bx1 + int(90 * sc), by, fill="#3d8bff", width=int(4 * sc), capstyle="round")
    shared = {"state": None, "polled": 0, "kicked": False}
    t0 = time.time()

    def poller():
        while True:
            shared["state"] = get_state()
            shared["polled"] += 1
            if shared["state"] is None and not shared["kicked"] and not boot and time.time() - t0 > 2:
                shared["kicked"] = True
                start_agent()
            time.sleep(0.4)
    threading.Thread(target=poller, daemon=True).start()

    anim = {"x": 0.0, "alpha": 0.0, "closing": False, "ready_at": None}

    def tick():
        # indeterminate bar
        span = bx2 - bx1 - int(90 * sc)
        anim["x"] = (anim["x"] + 0.018) % 1.0
        p = (1 - abs(1 - 2 * anim["x"]))
        c.coords(seg, bx1 + span * p, by, bx1 + span * p + int(90 * sc), by)
        text, ready = describe(shared["state"])
        if shared["state"] is None and time.time() - t0 > 45:
            text, ready = "The nAV agent did not start - open nAV again or check the logs", True
        c.itemconfigure(status, text=text)
        if ready and anim["ready_at"] is None:
            anim["ready_at"] = time.time()
            c.coords(seg, bx1, by, bx2, by)
        if anim["ready_at"] and time.time() - anim["ready_at"] > (1.4 if boot else 0.6) and time.time() - t0 > 1.6:
            anim["closing"] = True
        if anim["closing"]:
            anim["alpha"] -= 0.08
            if anim["alpha"] <= 0:
                root.destroy()
                return
        elif anim["alpha"] < 1:
            anim["alpha"] = min(1.0, anim["alpha"] + 0.1)
        root.attributes("-alpha", max(0.0, anim["alpha"]))
        if anim["ready_at"] is None or anim["closing"]:
            pass
        root.after(30, tick)

    root.deiconify()
    root.after(10, tick)
    root.mainloop()
    return shared["state"]


# ---------------------------------------------------------------- main window
def find_window():
    return user32.FindWindowW(None, TITLE)


def set_window_icon(hwnd):
    IMAGE_ICON, LR_LOADFROMFILE, WM_SETICON = 1, 0x10, 0x80
    for kind, size in ((1, 256), (0, 32)):          # ICON_BIG, ICON_SMALL
        h = user32.LoadImageW(None, ICON, IMAGE_ICON, size if kind else 16, size if kind else 16, LR_LOADFROMFILE)
        if h:
            user32.SendMessageW(hwnd, WM_SETICON, kind, h)


def window():
    try:
        import webview
    except Exception:
        return browser_fallback()
    storage = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "nAV", "webview")
    os.makedirs(storage, exist_ok=True)
    w = webview.create_window(TITLE, URL, width=1380, height=900, min_size=(1000, 680),
                              background_color="#0f1115", text_select=True)

    def on_shown():
        for _ in range(50):
            h = find_window()
            if h:
                set_window_icon(h)
                break
            time.sleep(0.1)
    w.events.shown += on_shown
    try:
        webview.start(gui="edgechromium", private_mode=False, storage_path=storage)
    except Exception:
        browser_fallback()


def browser_fallback():
    for exe in (os.path.join(os.environ.get("ProgramFiles", ""), r"Google\Chrome\Application\chrome.exe"),
                os.path.join(os.environ.get("ProgramFiles(x86)", ""), r"Microsoft\Edge\Application\msedge.exe")):
        if os.path.isfile(exe):
            subprocess.Popen([exe, "--app=" + URL, "--window-size=1380,900"])
            return
    import webbrowser
    webbrowser.open(URL)


def main():
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    except Exception:
        pass
    args = sys.argv[1:]
    if "--splash-only" in args:
        splash(boot=True)
        return
    # one window only: bring the existing one to the front
    ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\nAVApp")
    if ctypes.windll.kernel32.GetLastError() == 183:
        h = find_window()
        if h:
            user32.ShowWindow(h, 9)            # SW_RESTORE
            user32.SetForegroundWindow(h)
        return
    if "--no-splash" not in args or get_state() is None:
        if get_state() is None:
            start_agent()
        splash(boot=False)
    window()


if __name__ == "__main__":
    main()
