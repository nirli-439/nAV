"""Real-time protection: directory watchers (ReadDirectoryChangesW), a settle/debounce
stage, scanner threads, and removable-drive monitoring."""
import collections
import ctypes
import logging
import os
import queue
import string
import threading
import time

import pywintypes
import win32api
import win32con
import win32file

import actions
import config
import exclusions
import store

log = logging.getLogger("realtime")
FILE_LIST_DIRECTORY = 0x0001
NOTIFY = (win32con.FILE_NOTIFY_CHANGE_FILE_NAME | win32con.FILE_NOTIFY_CHANGE_LAST_WRITE |
          win32con.FILE_NOTIFY_CHANGE_SIZE | 0x40)   # FILE_NOTIFY_CHANGE_CREATION
SKIP_EXT = {".etl", ".log", ".ldb", ".lock", ".db-wal", ".db-shm", ".db-journal", ".sqlite-wal",
            ".sqlite-shm", ".sqlite-journal", ".pf", ".evtx", ".jfm", ".edb", ".chk", ".blf",
            ".regtrans-ms", ".lnk.tmp"}


class Watcher(threading.Thread):
    def __init__(self, root, sink):
        super().__init__(daemon=True, name="watch:" + root)
        self.root, self.sink = root, sink
        self.handle = None
        self.running = True

    def run(self):
        try:
            self.handle = win32file.CreateFile(
                self.root, FILE_LIST_DIRECTORY,
                win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE,
                None, win32con.OPEN_EXISTING, win32con.FILE_FLAG_BACKUP_SEMANTICS, None)
        except pywintypes.error as e:
            log.warning("cannot watch %s: %s", self.root, e)
            return
        log.info("watching %s", self.root)
        while self.running:
            try:
                changes = win32file.ReadDirectoryChangesW(self.handle, 1 << 16, True, NOTIFY, None, None)
            except pywintypes.error as e:
                if self.running:
                    log.warning("watch %s stopped: %s", self.root, e)
                break
            for act, rel in changes:
                if act in (1, 3, 5):       # added, modified, renamed-to
                    try:
                        self.sink(os.path.join(self.root, rel))
                    except Exception:      # never let one bad event kill the watcher
                        log.exception("watch %s: event %s", self.root, rel)

    def stop(self):
        """Never blocks. ReadDirectoryChangesW is a synchronous call on another thread, and
        CloseHandle on its directory handle waits until the next change in that folder -
        on a quiet folder (C:\\Windows\\Temp) that can be days. So cancel the pending
        read with CancelSynchronousIo first, and close the handle on a helper thread."""
        self.running = False
        threading.Thread(target=self._close, daemon=True, name="unwatch:" + self.root).start()

    def _close(self):
        try:
            if self.native_id and self.is_alive():
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                k32.OpenThread.restype = ctypes.c_void_p
                h = k32.OpenThread(0x0001, False, self.native_id)      # THREAD_TERMINATE
                if h:
                    for _ in range(20):
                        if not self.is_alive():
                            break
                        k32.CancelSynchronousIo(ctypes.c_void_p(h))
                        self.join(0.1)
                    k32.CloseHandle(ctypes.c_void_p(h))
        except Exception:
            log.exception("unwatch %s", self.root)
        try:
            if self.handle:
                win32api.CloseHandle(self.handle)
        except Exception:
            pass


class RealTime:
    def __init__(self, pool):
        self.pool = pool
        self.watchers = {}
        self.pending = {}                 # path -> last event time
        self.plock = threading.Lock()
        self.life = threading.RLock()     # start/stop/restart run one at a time
        self.q = queue.Queue(maxsize=20000)
        self.queued = set()
        self.recent = collections.OrderedDict()   # (path,size,mtime) -> ts
        self.enabled = False
        self.paused_until = 0
        self.stats = {"events": 0, "scanned": 0, "threats": 0, "alerts": 0, "errors": 0,
                      "last_file": "", "started": time.time()}
        self.drives = set()
        self.reload_config()
        threading.Thread(target=self._settler, daemon=True, name="rt-settle").start()
        for i in range(2):
            threading.Thread(target=self._scanner, daemon=True, name="rt-scan%d" % i).start()
        threading.Thread(target=self._drive_poll, daemon=True, name="rt-drives").start()

    # ---- config / lifecycle
    def reload_config(self):
        c = config.load()["realtime"]
        self.cfg = c
        self.excl = tuple(os.path.normcase(p.rstrip("\\/")) + os.sep
                          for p in list(c["exclude_paths"]) + [str(config.DATA_DIR), str(config.ROOT)] if p)
        self.excl_names = {n.lower() for n in c.get("exclude_dir_names", [])}

    def start(self):
        with self.life:
            self._start()

    def _start(self):
        self.reload_config()
        self.enabled = True
        for p in self.cfg["watch_paths"]:
            self._watch(p)
        for d in self.drives:
            self._watch(d)
        store.add_event("info", "info", "Real-time protection started", "", "realtime",
                        {"paths": list(self.watchers)})

    def stop(self, reason="stopped"):
        with self.life:
            self._stop(reason)

    def restart(self, reason="restarting with new settings"):
        with self.life:
            if self.enabled:
                self._stop(reason)
                self._start()

    def _stop(self, reason="stopped"):
        self.enabled = False
        for w in list(self.watchers.values()):
            w.stop()
        self.watchers.clear()
        store.add_event("info", "warning", "Real-time protection " + reason, "", "realtime")

    def pause(self, minutes):
        self.paused_until = time.time() + minutes * 60
        span = "%d minutes" % minutes if minutes < 120 else "%d hours" % (minutes // 60)
        store.add_event("info", "warning", "Real-time protection paused for " + span, "", "realtime")
        actions.notify("Protection paused", "Real-time protection is paused for %s." % span,
                       "protection", "warning")

    @property
    def active(self):
        return self.enabled and time.time() >= self.paused_until

    def _watch(self, path):
        path = os.path.normpath(path)
        if path in self.watchers or not os.path.isdir(path):
            return
        w = Watcher(path, self.on_event)
        w._t0 = time.time()
        self.watchers[path] = w
        w.start()

    # ---- pipeline
    def excluded(self, path, where="watch"):
        """where: "watch" (file writes, program starts) or "scan" (scan jobs) - your exclusions can differ per use."""
        n = os.path.normcase(path)
        if n.startswith(self.excl):
            return True
        parts = {p.lower() for p in n.split(os.sep)}
        if parts & self.excl_names:
            return True
        return os.path.splitext(n)[1] in SKIP_EXT or actions.path_excluded(path) or exclusions.excluded(path, where)

    def on_event(self, path):
        self.stats["events"] += 1
        if not self.active or self.excluded(path):
            return
        with self.plock:
            self.pending[path] = time.time()

    def submit(self, path, prio=False):
        """Queue a path for scanning (also used by process monitor / USB)."""
        if path in self.queued:
            return
        try:
            self.queued.add(path)
            self.q.put_nowait((path, prio))
        except queue.Full:
            self.queued.discard(path)

    def _settler(self):
        while True:
            time.sleep(0.3)
            settle = float(self.cfg.get("settle_seconds", 1.0))
            now = time.time()
            ready = []
            with self.plock:
                for p, t in list(self.pending.items()):
                    if now - t >= settle:
                        ready.append(p)
                        del self.pending[p]
            for p in ready:
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if not os.path.isfile(p) or st.st_size == 0:
                    continue
                if st.st_size > self.cfg.get("max_file_mb", 200) * 1024 * 1024:
                    continue
                key = (p, st.st_size, st.st_mtime_ns)
                if key in self.recent:
                    continue
                self.submit(p)

    def _scanner(self):
        while True:
            path, prio = self.q.get()
            self.queued.discard(path)
            try:
                st = os.stat(path)
            except OSError:
                continue
            key = (path, st.st_size, st.st_mtime_ns)
            if key in self.recent and not prio:
                continue
            opts = dict(config.load()["scan"])
            r = self.pool.scan(path, opts)
            self.recent[key] = time.time()
            while len(self.recent) > 50000:
                self.recent.popitem(last=False)
            self.stats["scanned"] += 1
            self.stats["last_file"] = path
            store.bump("rt_scanned")
            if not r.get("ok"):
                if r.get("fatal"):
                    self.stats["errors"] += 1
                    store.add_event("error", "warning", "Scanner %s" % r.get("error"), path, "realtime")
                continue
            res = r["result"]
            if res["found"]:
                d = actions.handle(path, res, "realtime")
                self.stats["alerts" if actions.is_weak(res) else "threats"] += 1
                if d.get("action") == "allowed":
                    continue

    # ---- removable drives
    def _drive_poll(self):
        while True:
            try:
                if self.cfg.get("watch_removable", True):
                    mask = win32api.GetLogicalDrives()
                    now = set()
                    for i, letter in enumerate(string.ascii_uppercase):
                        if mask & (1 << i):
                            root = letter + ":\\"
                            if win32file.GetDriveType(root) == win32con.DRIVE_REMOVABLE:
                                now.add(root)
                    for root in now - self.drives:
                        log.info("removable drive %s inserted", root)
                        store.add_event("info", "info", "Removable drive inserted - scanning", root, "usb")
                        actions.notify("USB drive connected", "Scanning %s" % root, "scans", "info")
                        if self.enabled:
                            self._watch(root)
                        if self.on_new_drive:
                            self.on_new_drive(root)
                    for root in self.drives - now:
                        w = self.watchers.pop(os.path.normpath(root), None)
                        if w:
                            w.stop()
                    self.drives = now
            except Exception:
                log.exception("drive poll")
            self._heal()
            time.sleep(3)

    def _heal(self):
        """Watchdog: restart any watcher thread that died while protection is on."""
        if not self.enabled:
            return
        try:
            for p, w in list(self.watchers.items()):
                if not w.is_alive() and self.watchers.get(p) is w:
                    if time.time() - getattr(w, "_t0", 0) < 30:
                        continue
                    log.warning("watcher for %s died - restarting", p)
                    self.watchers.pop(p, None)
                    self._watch(p)
        except Exception:
            log.exception("watch heal")

    on_new_drive = None   # set by main: fn(root) -> starts a scan job
