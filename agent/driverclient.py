"""User-mode side of the nAVFlt minifilter: answers "may this image be mapped
executable?" requests. Overlapped I/O + completion port (like the WDK scanner sample).
Fail-open: anything slow or unknown is allowed; a slow scan still finishes in the
background and quarantines afterwards."""
import concurrent.futures as cf
import ctypes
import logging
import os
import string
import threading
import time
from ctypes import wintypes

import actions
import config
import exclusions

log = logging.getLogger("driver")
PORT_NAME = "\\nAVFltPort"
ALLOW, BLOCK = 0, 1
REPLY_WITHIN = 2.5          # seconds; the driver gives up (allows) at 3 s
SKIP_PREFIXES = tuple(os.path.normcase(p) for p in (
    os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32") + os.sep,
    os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "SysWOW64") + os.sep,
    os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "WinSxS") + os.sep,
    os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Microsoft.NET") + os.sep,
    os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "servicing") + os.sep,
    str(config.ROOT) + os.sep,
))

fltlib = ctypes.WinDLL("fltlib")
k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class OVERLAPPED(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t),
                ("Offset", wintypes.DWORD), ("OffsetHigh", wintypes.DWORD), ("hEvent", wintypes.HANDLE)]


class MSG(ctypes.Structure):          # FILTER_MESSAGE_HEADER + NAV_SCAN_REQUEST + OVERLAPPED
    _fields_ = [("ReplyLength", ctypes.c_ulong), ("MessageId", ctypes.c_ulonglong),
                ("Version", ctypes.c_ulong), ("ProcessId", ctypes.c_ulong), ("PathBytes", ctypes.c_ulong),
                ("Path", ctypes.c_wchar * 1024), ("Ovl", OVERLAPPED)]


class REPLY(ctypes.Structure):        # FILTER_REPLY_HEADER + NAV_SCAN_REPLY
    _fields_ = [("Status", ctypes.c_long), ("MessageId", ctypes.c_ulonglong),
                ("Verdict", ctypes.c_ulong), ("Reserved", ctypes.c_ulong)]


MSG_SIZE = MSG.Ovl.offset
fltlib.FilterConnectCommunicationPort.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.WORD,
                                                  ctypes.c_void_p, ctypes.POINTER(wintypes.HANDLE)]
fltlib.FilterConnectCommunicationPort.restype = ctypes.c_long
fltlib.FilterGetMessage.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
fltlib.FilterGetMessage.restype = ctypes.c_long
fltlib.FilterReplyMessage.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
fltlib.FilterReplyMessage.restype = ctypes.c_long
k32.CreateIoCompletionPort.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.c_size_t, wintypes.DWORD]
k32.CreateIoCompletionPort.restype = wintypes.HANDLE
k32.GetQueuedCompletionStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
                                          ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_void_p),
                                          wintypes.DWORD]
k32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
E_PENDING = ctypes.c_long(0x800703E5).value


class DriverClient:
    def __init__(self, pool, rt, nthreads=4):
        self.pool, self.rt, self.n = pool, rt, nthreads
        self.connected = False
        self.stats = {"requests": 0, "blocked": 0, "timeouts": 0, "cached": 0}
        self.cache = {}
        self.devmap = {}
        self.exec = cf.ThreadPoolExecutor(4, thread_name_prefix="drv-scan")
        threading.Thread(target=self._connect_loop, daemon=True, name="driver").start()

    # ---- path mapping \Device\HarddiskVolume3\x -> C:\x
    def _refresh_devmap(self):
        m = {}
        buf = ctypes.create_unicode_buffer(1024)
        for L in string.ascii_uppercase:
            if k32.QueryDosDeviceW(L + ":", buf, 1024):
                m[buf.value.lower()] = L + ":"
        self.devmap = m

    def to_dos(self, nt):
        for attempt in range(2):
            low = nt.lower()
            for dev, letter in self.devmap.items():
                if low.startswith(dev + "\\"):
                    return letter + nt[len(dev):]
            self._refresh_devmap()
        return None

    # ---- verdicts
    def verdict(self, nt_path, pid):
        path = self.to_dos(nt_path)
        if not path:
            return ALLOW
        n = os.path.normcase(path)
        if n.startswith(SKIP_PREFIXES) or not self.rt.active or actions.path_excluded(path) or exclusions.excluded(path, "watch"):
            return ALLOW
        try:
            st = os.stat(path)
        except OSError:
            return ALLOW
        key = (n, st.st_size, st.st_mtime_ns)
        hit = self.cache.get(key)
        if hit is not None:
            self.stats["cached"] += 1
            return hit
        fut = self.exec.submit(self.pool.scan, path, dict(config.load()["scan"]))
        try:
            r = fut.result(timeout=REPLY_WITHIN)
        except cf.TimeoutError:
            self.stats["timeouts"] += 1
            fut.add_done_callback(lambda f: self._late(path, key, f))
            return ALLOW
        return self._decide(path, key, r, pid)

    def _decide(self, path, key, r, pid):
        v = ALLOW
        res = r.get("result") or {}
        hmin = float(config.load()["actions"].get("block_heuristic_exec_score") or 0) if res.get("found") else 0
        bad = res.get("found") and (not actions.is_weak(res) or
                                    (hmin > 0 and float(res.get("heuristic_score") or 0) >= hmin))
        if r.get("ok") and bad and not actions.is_allowed(path, res):
            v = BLOCK
            self.stats["blocked"] += 1
            threading.Thread(target=actions.handle, args=(path, r["result"], "driver"), daemon=True).start()
            log.warning("BLOCKED execution of %s (%s) by pid %s", path, r["result"]["malware_name"], pid)
        if len(self.cache) > 20000:
            self.cache.clear()
        self.cache[key] = v
        return v

    def _late(self, path, key, fut):
        try:
            self._decide(path, key, fut.result(), None)
        except Exception:
            pass

    # ---- port I/O
    def _connect_loop(self):
        while True:
            port = wintypes.HANDLE()
            hr = fltlib.FilterConnectCommunicationPort(PORT_NAME, 0, None, 0, None, ctypes.byref(port))
            if hr != 0:
                self.connected = False
                time.sleep(15)
                continue
            log.info("connected to nAVFlt minifilter")
            self.connected = True
            if not getattr(self, "_announced", False):
                self._announced = True
                actions.notify("Kernel protection active",
                               "The nAVFlt driver is connected - known malware is now blocked before it can run.",
                               "protection", "info")
            self._serve(port)
            self.connected = False
            actions.notify("Kernel protection disconnected", "Reconnecting to the nAVFlt driver...",
                           "protection", "warning")
            k32.CloseHandle(port)
            time.sleep(2)

    def _serve(self, port):
        iocp = k32.CreateIoCompletionPort(port, None, 0, self.n)
        msgs = {}
        for _ in range(self.n * 2):
            m = MSG()
            msgs[ctypes.addressof(m.Ovl)] = m
            hr = fltlib.FilterGetMessage(port, ctypes.byref(m), MSG_SIZE, ctypes.byref(m.Ovl))
            if hr != E_PENDING:
                log.error("FilterGetMessage failed: 0x%08x", hr & 0xffffffff)
                return
        stop = threading.Event()

        def worker():
            nbytes, key, povl = wintypes.DWORD(), ctypes.c_size_t(), ctypes.c_void_p()
            while not stop.is_set():
                ok = k32.GetQueuedCompletionStatus(iocp, ctypes.byref(nbytes), ctypes.byref(key),
                                                   ctypes.byref(povl), 0xFFFFFFFF)
                if not ok or not povl.value:
                    stop.set()
                    break
                m = msgs.get(povl.value)
                if m is None:
                    continue
                self.stats["requests"] += 1
                path = m.Path[: m.PathBytes // 2]
                try:
                    v = self.verdict(path, m.ProcessId)
                except Exception:
                    log.exception("verdict")
                    v = ALLOW
                rep = REPLY(0, m.MessageId, v, 0)
                fltlib.FilterReplyMessage(port, ctypes.byref(rep), ctypes.sizeof(REPLY))
                ctypes.memset(ctypes.byref(m.Ovl), 0, ctypes.sizeof(OVERLAPPED))
                hr = fltlib.FilterGetMessage(port, ctypes.byref(m), MSG_SIZE, ctypes.byref(m.Ovl))
                if hr != E_PENDING:
                    stop.set()
                    break
        threads = [threading.Thread(target=worker, daemon=True, name="drv-io%d" % i) for i in range(self.n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        k32.CloseHandle(iocp)
        log.warning("minifilter port disconnected")

    def status(self):
        return {"connected": self.connected, **self.stats}
