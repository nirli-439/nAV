"""What happens when something is detected: kill, quarantine, record, notify."""
import ctypes
import fnmatch
import hashlib
import logging
import os
import re
import threading
from ctypes import wintypes

import config
import store

log = logging.getLogger("actions")
notify_cb = None          # set by main: fn(title, message)
_q_lock = threading.Lock()

# ---------------------------------------------------------------- quarantine via DLL
_dll = ctypes.CDLL(str(config.DLL_PATH))
_dll.akav_quarantine_file.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                                      ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_int)]
_dll.akav_quarantine_restore.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
_dll.akav_quarantine_delete.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
_dll.akav_quarantine_list_json.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
                                           ctypes.POINTER(ctypes.c_size_t)]
VAULT = str(config.QUARANTINE_DIR).encode("utf-8")


def quarantine(path, name, sig):
    _q_invalidate()
    out = ctypes.create_string_buffer(64)
    removed = ctypes.c_int()
    with _q_lock:
        rc = _dll.akav_quarantine_file(VAULT, path.encode("utf-8"), (name or "").encode("utf-8"),
                                       (sig or "").encode("utf-8"), out, 64, ctypes.byref(removed))
        _q_invalidate()
    return rc, out.value.decode(), bool(removed.value)


_q_cache = None          # quarantine listing is cached; native vault access only when it changes


def _q_invalidate():
    global _q_cache
    _q_cache = None


def quarantine_list():
    global _q_cache
    if _q_cache is not None:
        return list(_q_cache)
    import json
    need = ctypes.c_size_t()
    with _q_lock:
        _dll.akav_quarantine_list_json(VAULT, None, 0, ctypes.byref(need))
        buf = ctypes.create_string_buffer(need.value + 1024)
        rc = _dll.akav_quarantine_list_json(VAULT, buf, len(buf), ctypes.byref(need))
        if rc != 0:
            return []
        _q_cache = json.loads(buf.value.decode("utf-8", "replace"))
        return list(_q_cache)


def quarantine_restore(vid):
    _q_invalidate()
    entry = next((e for e in quarantine_list() if e["id"] == vid), None)
    with _q_lock:
        rc = _dll.akav_quarantine_restore(VAULT, vid.encode(), None)
        _q_invalidate()
    if rc == 0 and entry:
        # Restoring means "I trust this file" - allowlist it so real-time won't re-quarantine it.
        store.allow_add(entry["sha256"], entry["original_path"], "restored from quarantine")
    return rc == 0, entry


def quarantine_delete(vid):
    _q_invalidate()
    with _q_lock:
        ok = _dll.akav_quarantine_delete(VAULT, vid.encode()) == 0
        _q_invalidate()
        return ok


# ---------------------------------------------------------------- processes
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi")
PROCESS_TERMINATE, PROCESS_QUERY_LIMITED = 0x0001, 0x1000


def process_image(pid):
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED, False, pid)
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = wintypes.DWORD(len(buf))
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            return buf.value
    finally:
        k32.CloseHandle(h)
    return None


def all_pids():
    arr = (wintypes.DWORD * 8192)()
    got = wintypes.DWORD()
    psapi.EnumProcesses(arr, ctypes.sizeof(arr), ctypes.byref(got))
    return list(arr[: got.value // 4])


def kill_pid(pid):
    h = k32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not h:
        return False
    try:
        return bool(k32.TerminateProcess(h, 1))
    finally:
        k32.CloseHandle(h)


def kill_processes_using(path):
    target = os.path.normcase(os.path.abspath(path))
    killed = []
    for pid in all_pids():
        img = process_image(pid)
        if img and os.path.normcase(img) == target and pid != os.getpid():
            if kill_pid(pid):
                killed.append(pid)
    return killed


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_excl_cache = {"mtime": None, "trusted": (), "patterns": (), "platform": True}


def _exclusions():
    """Compiled "exclusions" config, re-read only when config.json changes (hot path)."""
    try:
        m = os.stat(config.CONFIG_PATH).st_mtime_ns
    except OSError:
        m = 0
    if _excl_cache["mtime"] != m:
        e = config.load().get("exclusions", {})
        _excl_cache.update(
            mtime=m,
            trusted=tuple(os.path.normcase(os.path.normpath(p)).rstrip("\\/") + os.sep
                          for p in e.get("trusted_paths", []) if p),
            patterns=tuple(os.path.normcase(p) for p in e.get("skip_patterns", []) if p),
            platform=bool(e.get("ignore_foreign_platform_rules", True)))
    return _excl_cache


def path_excluded(path):
    """True for files under a trusted folder or matching a skip pattern."""
    e = _exclusions()
    n = os.path.normcase(os.path.normpath(path))
    return n.startswith(e["trusted"]) or any(fnmatch.fnmatch(n, p) for p in e["patterns"])


_FOREIGN_RULE = re.compile(r"(?i)(^|[_\-.])(LNX|LINUX|ELF|MACOS|OSX|MACH-?O|ANDROID|APK)([_\-.]|$)")
_FOREIGN_MAGIC = (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                  b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"#!", b"PK\x03\x04")


def foreign_platform_hit(path, result):
    """A Linux/macOS/Android-only YARA rule matching a file that is none of those
    (e.g. a Windows text file that merely mentions /etc/passwd): not a real threat here."""
    if not result or not _exclusions()["platform"] or result.get("scanner_id") == "hash":
        return False
    if not _FOREIGN_RULE.search(result.get("malware_name") or ""):
        return False
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return False
    return not head.startswith(_FOREIGN_MAGIC)


def is_allowed(path, result=None):
    if path_excluded(path) or foreign_platform_hit(path, result):
        return True
    try:
        allowed = {a["sha256"] for a in store.allowlist()}
        return bool(allowed) and sha256_file(path) in allowed
    except OSError:
        return False


def notify(title, msg, category="threats", severity="info"):
    """Alert the user: always recorded in the dashboard's notification list; shown as a
    Windows pop-up when pop-ups and this category are enabled in Settings."""
    try:
        store.add_notification(category, severity, title, msg)
    except Exception:
        log.exception("store notification")
    cfg = config.load()
    n = cfg.get("notifications", {})
    if not (n.get("popups", True) and n.get(category, True) and cfg["actions"].get("notify", True)):
        return
    if notify_cb:
        try:
            notify_cb(title, msg)
        except Exception:
            log.exception("notify failed")


# ---------------------------------------------------------------- main entry
def handle(path, result, source, pid=None):
    """result: scan result dict with found=True. source: realtime|process|scan:<id>|usb"""
    cfg = config.load()["actions"]
    name = result.get("malware_name") or "Unknown"
    heuristic = result.get("scanner_id") == "heuristic"
    if is_allowed(path, result):
        log.info("ignored %s on %s (trusted / excluded)", name, path)
        return {"action": "allowed"}
    score = float(result.get("heuristic_score") or 0)
    hq = int(cfg.get("quarantine_heuristic_min_score") or 0)
    do_quarantine = cfg.get("auto_quarantine", True) and (not heuristic or (hq > 0 and score >= hq))
    detail = {k: result.get(k) for k in ("malware_name", "signature_id", "scanner_id", "file_type",
                                         "heuristic_score", "size")}
    killed = []
    if do_quarantine and cfg.get("kill_process", True):
        if pid:
            if kill_pid(pid):
                killed.append(pid)
        killed += [p for p in kill_processes_using(path) if p not in killed]
    action = "alert"
    if do_quarantine:
        rc, vid, removed = quarantine(path, name, result.get("signature_id"))
        if rc == 0:
            action = "quarantined" if removed else "quarantined-pending-reboot"
            detail["vault_id"] = vid
        else:
            action = "quarantine-failed"
    detail.update(action=action, killed=killed)
    if heuristic and action == "alert":
        store.add_event("alert", "warning", name, path, source, detail)
        store.bump("alerts")
        notify("Suspicious file", "%s\n%s" % (os.path.basename(path), name), "threats", "warning")
    else:
        store.add_event("threat", "critical", name, path, source, detail)
        store.bump("threats")
        verb = {"quarantined": "Quarantined", "quarantined-pending-reboot": "Quarantined (removal at reboot)",
                "quarantine-failed": "FAILED to quarantine"}.get(action, "Detected")
        notify("Threat blocked" if action.startswith("quarantined") else "Threat detected",
               "%s: %s\n%s%s" % (verb, name, os.path.basename(path),
                                  ("\nKilled process %s" % ", ".join(map(str, killed))) if killed else ""),
               "threats", "critical")
    log.warning("%s %s %s (%s)", action, name, path, source)
    return detail
