"""Supervised pool of scan worker processes."""
import itertools
import json
import logging
import os
import queue
import subprocess
import sys
import threading
import time
from multiprocessing.connection import Listener
from pathlib import Path

import config

log = logging.getLogger("pool")
NO_WINDOW = 0x08000000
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

    def start(self):
        self.gen = self.pool.gen
        self.proc = subprocess.Popen(
            [python_exe(), "-I", str(config.AGENT_DIR / "scanworker.py"), self.pool.address,
             str(self.pool.init_path)],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=open(config.LOG_DIR / ("worker-%s.log" % self.pool.name), "ab"),
            creationflags=NO_WINDOW, cwd=str(config.ROOT))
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
    def __init__(self, name, size, init_provider):
        self.name = name
        self.size = size
        self.init_provider = init_provider      # () -> dict for the worker init json
        self.gen = 0
        self.authkey = os.urandom(32)
        self.listener = Listener(family="AF_PIPE", authkey=self.authkey)
        self.address = self.listener.address
        self.init_path = config.DATA_DIR / ("worker-init-%s.json" % name)
        self._accept_lock = threading.Lock()
        self.idle = queue.Queue()
        self.write_init()
        self.workers = [Worker(self) for _ in range(size)]
        for w in self.workers:
            self.idle.put(w)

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

    def scan(self, path, opts=None, timeout=90):
        w = self.idle.get()
        try:
            return w.scan(path, opts or {}, timeout)
        except Exception as e:
            log.exception("pool scan error")
            w.stop()
            return {"ok": False, "error": str(e)}
        finally:
            self.idle.put(w)

    def shutdown(self):
        while not self.idle.empty():
            self.idle.get().stop()
        try:
            self.listener.close()
        except Exception:
            pass
