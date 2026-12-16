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
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402

PORT = config.load()["web"]["port"]
URL = "http://127.0.0.1:%d/" % PORT
ICON = os.path.join(str(config.ROOT), "gui", "nav.ico")
LOGO = os.path.join(str(config.ROOT), "gui", "nav.png")
APP_ID = "nirhl.nAV"
VERSION = (config.ROOT / "VERSION").read_text().strip() if (config.ROOT / "VERSION").exists() else "dev"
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


def post(path, body, timeout=10):
    req = urllib.request.Request(URL + path.lstrip("/"), json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "X-Akeso": "1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read() or b"{}")
    except Exception:
        return None


def msgbox(text, flags=0x40):                 # MB_ICONINFORMATION; returns the button id
    return user32.MessageBoxW(None, text, "nAV", flags | 0x40000)     # MB_TOPMOST


def scan_path(path):
    """Right-click > Scan with nAV."""
    r = post("/api/scan", {"kind": "manual", "path": path})
    if r is None:
        start_agent()
        msgbox("The nAV agent is not running - it is starting now. Try again in a few seconds.", 0x30)
        return False
    if r.get("error"):
        msgbox("Can't scan %s:\n\n%s" % (path, r["error"]), 0x30)
        return False
    return True


SANDBOX_EXE = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsSandbox.exe")


def sandbox(path):
    """Right-click > Run in nAV sandbox: opens a copy of the file in Windows Sandbox - a throw-away
    virtual PC that can't see your files, network or clipboard, and is wiped when closed."""
    import shutil
    import uuid
    from xml.sax.saxutils import escape
    if not os.path.exists(SANDBOX_EXE):
        if msgbox("Windows Sandbox is not turned on.\n\nTurn it on now? Windows needs a restart afterwards.\n"
                  "(Windows Pro, Enterprise or Education with virtualization enabled.)", 0x24) == 6:   # YESNO, IDYES
            r = post("/api/modules/tools/action", {"name": "enable_sandbox"}, timeout=900) or \
                {"error": "the nAV agent is not running"}
            msgbox("Windows Sandbox is on. Restart Windows, then use 'Run in nAV sandbox' again." if r.get("ok")
                   else "Could not turn on Windows Sandbox:\n\n" + r.get("error", "?"), 0x40 if r.get("ok") else 0x10)
        return
    # a copy in its own folder: the sandbox sees only this file (read-only), never its neighbours
    box = os.path.join(os.environ.get("TEMP", "."), "nAV-sandbox", uuid.uuid4().hex[:8])
    os.makedirs(box)
    name = os.path.basename(path)
    shutil.copy2(path, os.path.join(box, name))
    inner = r"C:\Users\WDAGUtilityAccount\Desktop\nAV"
    wsb = os.path.join(box + ".wsb")
    with open(wsb, "w", encoding="utf-8") as f:
        f.write("<Configuration><Networking>Disable</Networking><ClipboardRedirection>Disable</ClipboardRedirection>"
                "<AudioInput>Disable</AudioInput><VideoInput>Disable</VideoInput>"
                "<MappedFolders><MappedFolder><HostFolder>%s</HostFolder><SandboxFolder>%s</SandboxFolder>"
                "<ReadOnly>true</ReadOnly></MappedFolder></MappedFolders>"
                "<LogonCommand><Command>explorer.exe \"%s\"</Command></LogonCommand></Configuration>"
                % (escape(box), escape(inner), escape(inner + "\\" + name)))
    subprocess.Popen([SANDBOX_EXE, wsb])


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
    img = ImageTk.PhotoImage(Image.open(LOGO).resize((int(96 * sc), int(96 * sc)), Image.LANCZOS))
    cx, cy, rr = int(92 * sc), int(118 * sc), int(64 * sc)
    c.create_oval(cx - rr, cy - rr, cx + rr, cy + rr, outline="#1f2631", width=max(2, int(3 * sc)))       # ring track
    ring = c.create_arc(cx - rr, cy - rr, cx + rr, cy + rr, start=90, extent=-80, style="arc",
                        outline="#3d8bff", width=max(2, int(3 * sc)))
    ring2 = c.create_arc(cx - rr, cy - rr, cx + rr, cy + rr, start=270, extent=-30, style="arc",
                         outline="#7cc0ff", width=max(2, int(3 * sc)))
    c.create_image(cx, cy, image=img)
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

    anim = {"x": 0.0, "alpha": 0.0, "closing": False, "ready_at": None, "a": 90.0}

    def tick():
        # spinning ring around the logo; turns into a full green circle when protection is up
        if anim["ready_at"] is None:
            anim["a"] = (anim["a"] - 7) % 360
            c.itemconfigure(ring, start=anim["a"], extent=-80 - 50 * abs(1 - 2 * anim["x"]))
            c.itemconfigure(ring2, start=(anim["a"] + 180) % 360)
        else:
            c.itemconfigure(ring, start=90, extent=-359.9, outline="#22c55e")
            c.itemconfigure(ring2, extent=0)
        # indeterminate bar
        span = bx2 - bx1 - int(90 * sc)
        anim["x"] = (anim["x"] + 0.018) % 1.0
        p = (1 - abs(1 - 2 * anim["x"]))
        if anim["ready_at"] is None:
            c.coords(seg, bx1 + span * p, by, bx1 + span * p + int(90 * sc), by)
        else:
            c.itemconfigure(seg, fill="#22c55e")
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


def window(url=URL):
    try:
        import webview
    except Exception:
        return browser_fallback()
    storage = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "nAV", "webview")
    os.makedirs(storage, exist_ok=True)
    w = webview.create_window(TITLE, url, width=1380, height=900, min_size=(720, 560),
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


def alert(since):
    """Detection pop-up (bottom-right, on top). One window queues every live detection;
    a second launch just exits - the open window picks new detections up itself."""
    ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\nAVAlert")
    if ctypes.windll.kernel32.GetLastError() == 183:
        return
    import winsound
    import webview
    from ctypes import wintypes
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        pass
    wa = wintypes.RECT()
    user32.SystemParametersInfoW(0x30, 0, ctypes.byref(wa), 0)          # SPI_GETWORKAREA (physical px)
    sc = user32.GetDpiForSystem() / 96.0
    W, H, M = 460, 420, 14

    class Api:
        def close(self):
            w.destroy()

        def scale(self, dpr=1):             # size in CSS px: the page renders at the monitor's scale
            k = max(1.0, float(dpr or 1)) / sc
            if k > 1.01:
                ww, hh = int(W * k), int(H * k)
                w.resize(ww, hh)
                w.move(int(wa.right / sc) - ww - M, int(wa.bottom / sc) - hh - M)

    w = webview.create_window("nAV alert", URL + "alert.html?since=" + since, width=W, height=H,
                              x=int(wa.right / sc) - W - M, y=int(wa.bottom / sc) - H - M,
                              frameless=True, on_top=True, resizable=False, background_color="#151719",
                              js_api=Api())
    w.events.shown += lambda: winsound.MessageBeep(0x10)                 # MB_ICONHAND
    webview.start(gui="edgechromium", private_mode=True)


TOAST_HASH = {"threats": "events", "scans": "scan", "updates": "settings", "modules": "protection",
              "protection": "protection", "web": "m-web", "vpn": "m-vpn", "privacy": "m-privacy", "ai": "m-ai",
              "soc": "m-soc"}


def toast(since):
    """nAV-styled notification stack (bottom-right, on top, doesn't take focus) instead of the
    Windows toast. One window shows every notification; a second launch exits - the open window
    picks new ones up itself and closes once they've all been dismissed or timed out."""
    ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\nAVToast")
    if ctypes.windll.kernel32.GetLastError() == 183:
        return
    import webview
    from ctypes import wintypes
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        pass
    wa = wintypes.RECT()
    user32.SystemParametersInfoW(0x30, 0, ctypes.byref(wa), 0)          # SPI_GETWORKAREA (physical px)
    sc = user32.GetDpiForSystem() / 96.0
    W, M = 380, 14
    right, bottom = int(wa.right / sc) - W - M, int(wa.bottom / sc) - M          # first guess, fixed by fit()
    ha = user32.FindWindowW(None, "nAV alert")
    if ha:                                                               # sit above a detection pop-up
        r = wintypes.RECT()
        user32.GetWindowRect(ha, ctypes.byref(r))
        bottom = int(r.top / sc) - 10

    lock, want, k = threading.Lock(), [0], [1.0]

    class Api:
        def fit(self, h, dpr=1):
            """h: content height in CSS px. WebView2 renders at the monitor's scale (devicePixelRatio)
            while the window is sized in pixels, so convert - else text wraps and cards get cut off."""
            k[0] = max(1.0, float(dpr or 1)) / sc
            want[0] = max(40, min(600, int(h)))
            with lock:
                while True:
                    h = want[0]
                    ww, hh = int(W * k[0]), int(h * k[0])
                    w.resize(ww, hh)
                    w.move(int(wa.right / sc) - ww - M, bottom - hh)
                    if want[0] == h:
                        break

        def open(self, category=""):
            tab = TOAST_HASH.get(category or "", "")
            subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "--no-splash"] + (["--tab", tab] if tab else []),
                             creationflags=NO_WINDOW)

        def close(self):
            w.destroy()

    H = 96
    w = webview.create_window("nAV notification", URL + "toast.html?since=" + since, width=W, height=H,
                              x=right, y=bottom - H, frameless=True, on_top=True, resizable=False,
                              focus=False, shadow=True, easy_drag=False, background_color="#16181b", js_api=Api())
    webview.start(gui="edgechromium", private_mode=True)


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
    if "--alert" in args:
        alert(args[args.index("--alert") + 1])
        return
    if "--toast" in args:
        toast(args[args.index("--toast") + 1])
        return
    if "--sandbox" in args:
        sandbox(args[args.index("--sandbox") + 1])
        return
    url = URL
    if "--tab" in args:
        url, args = URL + "#" + args[args.index("--tab") + 1], args + ["--no-splash"]
    if "--scan" in args:
        if not scan_path(args[args.index("--scan") + 1]):
            return
        url, args = URL + "#scan", args + ["--no-splash"]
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
    window(url)


if __name__ == "__main__":
    main()
