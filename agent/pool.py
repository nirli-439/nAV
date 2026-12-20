"""Supervised pool of scan worker processes."""
import itertools
import json
import logging
import os
import subprocess
import sys
import threading
import time
from multiprocessing.connection import Listener
from pathlib import Path

import config

log = logging.getLogger("pool")
NO_WINDOW = 0x08000000
BELOW_NORMAL = 0x00004000
IDLE_PRIORITY = 0x00000040
_ids = itertools.count(1)


def python_exe():
    exe = Path(sys.executable)             # installed: nAV.exe (windowless); dev: python.exe -> pythonw.exe
    w = exe.with_name("pythonw.exe")
    return str(w if exe.name.lower() == "python.exe" and w.exists() else exe)


class Worker:
    def __init__(self, pool):
        self.pool = pool
        self.proc = None
        self.conn = None
        self.gen = -1
        self.lock = threading.Lock()       # held while scanning; the idle reaper only takes free workers
        self.last = 0.0

    def start(self):
        self.gen = self.pool.gen
        self.proc = subprocess.Popen(
            [python_exe(), "-I", str(config.AGENT_DIR / "scanworker.py"), self.pool.address,
             str(self.pool.init_path)],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=open(config.LOG_DIR / ("worker-%s.log" % self.pool.name), "ab"),
            creationflags=NO_WINDOW | (IDLE_PRIORITY if self.pool.background else BELOW_NORMAL),
            env=dict(os.environ, NAV_BACKGROUND="1" if self.pool.background else "0"), cwd=str(config.ROOT))
        # the pipe authkey goes over stdin, never on the (world-readable) command line
        try:
            self.proc.stdin.write(self.pool.authkey.hex().encode() + b"\n")
            self.proc.stdin.close()
        except OSError:
            pass
        deadline = time.time() + 120
        while True:
            try:
                self.conn = self.pool.accept(timeout=max(1, deadline - time.time()))
                hello = self.conn.recv()
                log.info("worker %s pid=%s ready (%s)", self.pool.name, hello.get("pid"), hello.get("db_version"))
                return
            except Exception as e:
                if self.proc.poll() is not None or time.time() > deadline:
                    raise RuntimeError("scan worker failed to start: %s" % e)

    def stop(self):
        try:
            if self.conn:
                self.conn.send({"cmd": "exit"})
        except Exception:
            pass
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.wait(2)
        except Exception:
            pass
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        self.conn = None

    def scan(self, path, opts, timeout):
        if self.conn is None or self.gen != self.pool.gen or self.proc.poll() is not None:
            self.stop()
            self.start()
        rid = next(_ids)
        self.conn.send({"id": rid, "path": path, "opts": opts})
        if not self.conn.poll(timeout):
            log.warning("scan timeout (%ss) on %s - restarting worker", timeout, path)
            self.stop()
            return {"ok": False, "error": "timeout", "fatal": True}
        try:
            return self.conn.recv()
        except (EOFError, OSError):
            log.error("worker crashed while scanning %s - restarting", path)
            self.stop()
            return {"ok": False, "error": "scanner crashed", "fatal": True}


class WorkerPool:
    def __init__(self, name, size, init_provider, idle_timeout=None, background=False, keep_warm=0):
        """idle_timeout: seconds a started worker may sit unused before it exits (None = keep warm).
        Each worker holds its own copy of the engine + signatures (~150-230 MB), so pools that only
        run occasionally (scheduled / manual scans) should not keep theirs around."""
        self.name = name
        self.size = size
        self.idle_timeout = idle_timeout
        self.background = background            # idle CPU + very low disk/memory priority (scans)
        self.keep_warm = keep_warm              # started workers the reaper always leaves running
        self.init_provider = init_provider      # () -> dict for the worker init json
        self.gen = 0
        self.authkey = os.urandom(32)
        self.listener = Listener(family="AF_PIPE", authkey=self.authkey)
        self.address = self.listener.address
        self.init_path = config.DATA_DIR / ("worker-init-%s.json" % name)
        self._accept_lock = threading.Lock()
        self.write_init()
        self.workers = [Worker(self) for _ in range(size)]
        self.free = list(self.workers)
        self.cond = threading.Condition()
        if idle_timeout:
            threading.Thread(target=self._reaper, daemon=True, name="pool-reap:" + name).start()

    def _reaper(self):
        while True:
            time.sleep(max(5, min(30, self.idle_timeout / 2)))
            for w in self.workers:
                if sum(1 for x in self.workers if x.conn is not None) <= self.keep_warm:
                    break
                if w.conn is None or time.time() - w.last < self.idle_timeout:
                    continue
                if not w.lock.acquire(blocking=False):
                    continue                  # scanning right now
                try:
                    if w.conn is not None and time.time() - w.last >= self.idle_timeout:
                        log.info("worker %s idle for %ds - stopping it to free memory", self.name, time.time() - w.last)
                        w.stop()
                finally:
                    w.lock.release()

    def accept(self, timeout):
        # Listener.accept() has no timeout; run it in a helper thread.
        with self._accept_lock:
            box = {}
            t = threading.Thread(target=lambda: box.setdefault("c", self.listener.accept()), daemon=True)
            t.start()
            t.join(timeout)
            if "c" not in box:
                raise TimeoutError("worker did not connect")
            return box["c"]

    def write_init(self):
        self.init_path.write_text(json.dumps(self.init_provider()), encoding="utf-8")

    def reload(self):
        """New DB / allowlist / settings: workers restart lazily on next use."""
        self.write_init()
        self.gen += 1

    def _take(self):
        """Always the first free worker that is already running, else the first free one: extra
        workers start - and stay busy - only while the ones before them are all scanning."""
        with self.cond:
            while not self.free:
                self.cond.wait()
            w = min(self.free, key=lambda x: (x.conn is None, self.workers.index(x)))
            self.free.remove(w)
            return w

    def _give(self, w):
        with self.cond:
            self.free.append(w)
            self.cond.notify()

    def scan(self, path, opts=None, timeout=90):
        w = self._take()
        w.lock.acquire()
        try:
            return w.scan(path, opts or {}, timeout)
        except Exception as e:
            log.exception("pool scan error")
            w.stop()
            return {"ok": False, "error": str(e)}
        finally:
            w.last = time.time()
            w.lock.release()
            self._give(w)

    def shutdown(self):
        for w in self.workers:
            w.stop()
        try:
            self.listener.close()
        except Exception:
            pass
