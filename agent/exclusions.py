"""Your exclusions: folders, drives, files, file types and wildcard patterns nAV leaves alone.

Each one applies to scans (quick / full / scheduled / USB), to real-time watching (file writes, program
starts, the kernel driver) or to both. They live in config.json under exclusions.items.

Exclusions are what malware adds first, so every change is recorded, and one that appears in config.json
without going through nAV raises an alert.
"""
import fnmatch
import json
import logging
import os
import re
import threading
import time
import uuid

import config
import store

log = logging.getLogger("exclusions")
SCOPES = {"all": "Scans and real-time", "scan": "Scans only", "watch": "Real-time only"}
TYPES = {"folder": "Folder", "drive": "Drive", "file": "File", "ext": "File type", "pattern": "Pattern"}
SEEN = config.DATA_DIR / "exclusions_seen.json"
_lock = threading.RLock()
_cache = {"mtime": None, "scan": None, "watch": None}


def _norm(p):
    return os.path.normcase(os.path.normpath(os.path.expandvars(str(p).strip().strip('"'))))


def classify(value):
    """Work out what the user typed: .ext, a wildcard pattern, a drive, a folder or a file."""
    v = str(value or "").strip().strip('"')
    if re.fullmatch(r"\*?\.[A-Za-z0-9_\-]{1,16}", v):
        return "ext", v.lstrip("*").lower()
    if any(c in v for c in "*?"):
        return "pattern", v
    if re.fullmatch(r"[A-Za-z]:\\?", v):
        return "drive", v[0].upper() + ":\\"
    p = os.path.normpath(os.path.expandvars(v))
    if not re.match(r"^[A-Za-z]:\\", p):
        raise ValueError("use a full path such as D:\\Games, a drive such as E:, a file type such as .iso, or a pattern such as *\\cache\\*")
    if os.path.isfile(p):
        return "file", p
    return "folder", p.rstrip("\\")


def _system_drive():
    return (os.environ.get("SystemDrive") or "C:").upper() + "\\"


def risk(kind, value):
    """Why an exclusion would leave a big hole, or "" - refusing the worst, warning about the rest."""
    if kind == "drive" and value.upper() == _system_drive():
        return "block", "the Windows drive holds everything malware touches"
    if kind == "ext" and value in (".exe", ".dll", ".sys", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lnk", ".msi",
                                   ".com", ".cpl", ".jar", ".docm", ".xlsm", ".zip", ".iso", ".img", ".rar", ".7z"):
        return "warn", "malware arrives in %s files" % value
    if kind == "pattern" and value.strip("*\\") == "":
        return "block", "this matches every file"
    if kind in ("folder", "file"):
        n = _norm(value)
        home = _norm(config.HOME)
        win = _norm(os.environ.get("SystemRoot", r"C:\Windows"))
        exact = {_norm(_system_drive()): "block", win: "block", _norm(r"C:\Users"): "block", home: "block",
                 _norm(r"C:\ProgramData"): "warn", _norm(r"C:\Program Files"): "warn", _norm(r"C:\Program Files (x86)"): "warn"}
        if n in exact:
            return exact[n], "it is one of the main places malware lives"
        if n in {_norm(config.HOME / s) for s in ("Desktop", "Documents", "AppData", r"AppData\Local", r"AppData\Roaming")}:
            return "warn", "it is one of the main places malware lives"
        for top in (config.HOME / "Downloads", config.HOME / "AppData" / "Local" / "Temp", r"C:\Windows\Temp"):
            t = _norm(top)
            if n == t or n.startswith(t + os.sep):
                return "warn", "downloads and temporary files are where new malware first appears"
        if n.startswith(win + os.sep):
            return "warn", "it is inside Windows' own folder"
        if n.startswith(_norm(r"C:\Users\Public")):
            return "warn", "any program can write to the Public folder"
    return "", ""


def items():
    return [i for i in config.load().get("exclusions", {}).get("items", []) if isinstance(i, dict) and i.get("value")]


def _compile(where):
    pre, files, exts, pats = [], set(), set(), []
    for i in items():
        if i.get("scope", "all") not in ("all", where):
            continue
        k, v = i.get("type"), i["value"]
        if k in ("folder", "drive"):
            pre.append(_norm(v).rstrip("\\/") + os.sep)
        elif k == "file":
            files.add(_norm(v))
        elif k == "ext":
            exts.add(v.lower())
        elif k == "pattern":
            pats.append(os.path.normcase(v))
    return tuple(pre), files, exts, pats


def _refresh():
    try:
        m = os.stat(config.CONFIG_PATH).st_mtime_ns
    except OSError:
        m = 0
    if _cache["mtime"] != m:
        with _lock:
            _cache.update(mtime=m, scan=_compile("scan"), watch=_compile("watch"))
        try:
            check_outside()
        except Exception:
            log.exception("outside check")
    return _cache


def excluded(path, where):
    """where: "scan" or "watch"."""
    pre, files, exts, pats = _refresh()[where]
    if not (pre or files or exts or pats):
        return False
    n = os.path.normcase(os.path.normpath(path))
    if pre and (n + os.sep).startswith(pre):
        return True
    if n in files or (exts and os.path.splitext(n)[1] in exts):
        return True
    return any(fnmatch.fnmatch(n, p) for p in pats)


# ---- changes
def _seen():
    try:
        return set(json.loads(SEEN.read_text("utf-8")))
    except (OSError, ValueError):
        return None


def _set_seen(ids):
    try:
        SEEN.write_text(json.dumps(sorted(ids)), "utf-8")
    except OSError:
        log.exception("seen")


def label(i):
    return "%s %s (%s)" % (TYPES.get(i.get("type"), "?"), i.get("value"), SCOPES.get(i.get("scope"), "?").lower())


def check_outside():
    """An exclusion that showed up in config.json without nAV adding it: someone else wrote the file."""
    cur = items()
    seen = _seen()
    ids = {i.get("id") for i in cur}
    if seen is None:
        _set_seen(ids)
        return []
    new = [i for i in cur if i.get("id") not in seen]
    if new:
        import actions
        for i in new:
            store.add_event("info", "critical", "Exclusion added outside nAV: " + label(i), i.get("value", ""), "exclusions",
                            {"item": i})
        actions.notify("Exclusion added outside nAV", "\n".join(label(i) for i in new[:5]) +
                       "\nNot added from nAV's dashboard - remove it in Settings → Exclusions if it wasn't you.", "protection", "critical")
    if ids != seen:
        _set_seen(ids)
    return new


def add(value, scope="all", note="", force=False):
    if scope not in SCOPES:
        raise ValueError("unknown scope")
    kind, v = classify(value)
    lvl, why = risk(kind, v)
    if lvl == "block":
        raise ValueError("nAV won't exclude %s: %s" % (v, why))
    if lvl == "warn" and not force:
        return {"ok": False, "confirm": "Excluding %s leaves a gap: %s." % (v, why)}
    with _lock:
        cfg = config.load()
        lst = cfg.setdefault("exclusions", {}).setdefault("items", [])
        for i in lst:
            if i.get("type") == kind and _norm(i.get("value")) == _norm(v):
                i["scope"], i["note"] = scope, str(note)[:200] or i.get("note", "")
                break
        else:
            i = {"id": uuid.uuid4().hex[:10], "type": kind, "value": v, "scope": scope, "note": str(note)[:200],
                 "added": time.time(), "risk": why}
            lst.append(i)
        _set_seen({x.get("id") for x in lst})
        config.save(cfg)
    store.add_event("info", "warning" if why else "info", "Exclusion added: " + label(i), v, "user", {"item": i})
    return {"ok": True, "item": i}


def remove(iid):
    with _lock:
        cfg = config.load()
        lst = cfg.get("exclusions", {}).get("items", [])
        gone = [i for i in lst if i.get("id") == iid]
        if not gone:
            raise ValueError("unknown exclusion")
        cfg["exclusions"]["items"] = [i for i in lst if i.get("id") != iid]
        _set_seen({x.get("id") for x in cfg["exclusions"]["items"]})
        config.save(cfg)
    store.add_event("info", "info", "Exclusion removed: " + label(gone[0]), gone[0].get("value", ""), "user")
    return {"ok": True}


def listing():
    cfg = config.load()
    e, rt = cfg.get("exclusions", {}), cfg.get("realtime", {})
    return {"items": items(), "scopes": SCOPES, "types": TYPES,
            "builtin": {"paths": rt.get("exclude_paths", []), "dir_names": rt.get("exclude_dir_names", []),
                        "patterns": e.get("skip_patterns", []), "trusted": e.get("trusted_paths", [])}}


def pick(kind):
    """Windows' own folder / file dialog, shown on the user's desktop."""
    if kind == "file":
        s = ("Add-Type -AssemblyName System.Windows.Forms; $f=New-Object System.Windows.Forms.OpenFileDialog; "
             "$f.Title='nAV - choose a file to exclude'; $o=New-Object System.Windows.Forms.Form -Property @{TopMost=$true}; "
             "if($f.ShowDialog($o) -eq 'OK'){$f.FileName}")
    else:
        s = ("Add-Type -AssemblyName System.Windows.Forms; $f=New-Object System.Windows.Forms.FolderBrowserDialog; "
             "$f.Description='nAV - choose a folder or drive to exclude'; $f.ShowNewFolderButton=$false; "
             "$o=New-Object System.Windows.Forms.Form -Property @{TopMost=$true}; if($f.ShowDialog($o) -eq 'OK'){$f.SelectedPath}")
    from modules import run
    r = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-Command", s], timeout=600)
    return (r.stdout or "").strip().splitlines()[-1].strip() if (r.stdout or "").strip() else ""
