"""Scan worker process. Loads akesoav.dll + the signature DB and serves scan requests
from the agent over an authenticated multiprocessing pipe. Runs out-of-process so a
parser crash or hang can only kill this worker, never the agent.

argv: <pipe address> <init json path>; the authkey (hex) arrives on stdin
"""
import json
import os
import sys
from multiprocessing.connection import Client

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402

sys.path.insert(0, str(config.PYAKAV_DIR))
from pyakav import AkesoAV, ScanOptions  # noqa: E402


def read_key():
    buf = b""
    while not buf.endswith(b"\n") and len(buf) < 512:
        chunk = os.read(0, 512)
        if not chunk:
            break
        buf += chunk
    return bytes.fromhex(buf.decode().strip())


def make_opts(o):
    return ScanOptions(
        scan_archives=bool(o.get("archives", True)),
        scan_packed=bool(o.get("packed", True)),
        use_heuristics=int(o.get("heuristic_level", 2)) > 0,
        heuristic_level=int(o.get("heuristic_level", 2)),
        max_filesize=int(float(o.get("max_file_mb", 200)) * 1024 * 1024),
        timeout_ms=int(o.get("timeout_ms", 30000)),
        use_cache=True,
        use_whitelist=bool(o.get("whitelist", True)),
    )


def main():
    if os.environ.get("NAV_BACKGROUND") == "1":
        # PROCESS_MODE_BACKGROUND_BEGIN: idle CPU, very low I/O and memory priority - scans yield to the user
        ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), 0x00100000)
    address, init_path = sys.argv[1], sys.argv[2]
    authkey = read_key()
    init = json.loads(open(init_path, encoding="utf-8").read())
    av = AkesoAV(dll_path=str(config.DLL_PATH), db_path=init["db"], config_path=str(config.ENGINE_CONFIG_DIR))
    dll, h = av._dll, av._handle
    for s in init.get("signers", []):
        dll.akav_whitelist_add_signer(h, s.encode("utf-8"))
    for p in init.get("exclude_paths", []):
        dll.akav_whitelist_add_path(h, p.encode("utf-8"))
    for hx in init.get("allow_sha256", []):
        try:
            b = bytes.fromhex(hx)
            if len(b) == 32:
                dll.akav_whitelist_add_hash(h, (ctypes_u8 * 32).from_buffer_copy(b))
        except ValueError:
            pass
    conn = Client(address, authkey=authkey)
    conn.send({"ready": True, "pid": os.getpid(), "db_version": av.db_version})
    while True:
        try:
            msg = conn.recv()
        except (EOFError, OSError):
            break
        if msg.get("cmd") == "exit":
            break
        path = msg.get("path")
        try:
            r = av.scan_file(path, make_opts(msg.get("opts") or {}))
            conn.send({"id": msg.get("id"), "ok": True, "result": {
                "found": r.found, "malware_name": r.malware_name, "signature_id": r.signature_id,
                "scanner_id": r.scanner_id, "file_type": r.file_type,
                "heuristic_score": r.heuristic_score, "in_whitelist": r.in_whitelist,
                "size": r.total_size, "cached": r.cached, "scan_time_ms": r.scan_time_ms,
                "warnings": r.warnings}})
        except Exception as e:  # AkesoError (IO, bomb, timeout...)
            conn.send({"id": msg.get("id"), "ok": False, "error": str(e)})
    av.close()


import ctypes  # noqa: E402
ctypes_u8 = ctypes.c_uint8
# pyakav doesn't declare the whitelist prototypes; declare them here.
_orig_setup = AkesoAV._setup_prototypes


def _setup(self):
    _orig_setup(self)
    d = self._dll
    d.akav_whitelist_add_signer.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    d.akav_whitelist_add_path.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    d.akav_whitelist_add_hash.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8)]


AkesoAV._setup_prototypes = _setup

if __name__ == "__main__":
    main()
