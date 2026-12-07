r"""False-positive database - consulted only for YARA / heuristic hits (exact hash matches always count).

1. Rule list: config\fp_rules.txt (ships with nAV, grows with app updates) + the user's own
   "Never use this rule" list (config.json exclusions.disabled_rules).
2. Known-good files: CIRCL hashlookup (hashlookup.circl.lu) - NIST NSRL and other sets of
   legitimate software. Only the SHA-256 of the detected file is sent; answers are cached.
"""
import fnmatch
import json
import logging
import threading
import time
import urllib.error
import urllib.request

import config

log = logging.getLogger("fpdb")
LOOKUP = "https://hashlookup.circl.lu/lookup/"
CACHE = config.DATA_DIR / "fp_cache.json"
_lock = threading.Lock()
_rules = {"mtime": None, "list": ()}
try:
    _cache = json.loads(CACHE.read_text("utf-8"))
except (OSError, ValueError):
    _cache = {}


def _rule_list():
    f = config.ROOT / "config" / "fp_rules.txt"
    try:
        m = (f.stat().st_mtime_ns, config.CONFIG_PATH.stat().st_mtime_ns)
    except OSError:
        m = None
    if _rules["mtime"] != m or m is None:
        try:
            shipped = [ln.strip() for ln in f.read_text("utf-8").splitlines() if ln.strip() and not ln.startswith("#")]
        except OSError:
            shipped = []
        user = config.load().get("exclusions", {}).get("disabled_rules", [])
        _rules.update(mtime=m, list=tuple(r.lower() for r in shipped + list(user) if r))
    return _rules["list"]


def rule_suppressed(name):
    n = (name or "").lower()
    return bool(n) and any(fnmatch.fnmatchcase(n, r) for r in _rule_list())


def known_good(digest, timeout=3):
    """True if the hash is in a known-good software set (and not flagged malicious there).
    None = unknown / offline. Cached: good for 30 days, unknown for 1 day."""
    if not digest:
        return None
    kind = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(digest))
    if not kind:
        return None
    with _lock:
        c = _cache.get(digest)
    if c and time.time() - c[1] < (30 if c[0] else 1) * 86400:
        return c[0] or None
    try:
        req = urllib.request.Request(LOOKUP + kind + "/" + digest, headers={"User-Agent": "nAV", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read())
        good = not any(k.lower().startswith("knownmalicious") for k in d)
    except urllib.error.HTTPError as e:
        if e.code != 404:
            return None
        good = False
    except Exception:
        return None                                  # offline: decide without it
    with _lock:
        _cache[digest] = [good, time.time()]
        if len(_cache) > 20000:
            for k in sorted(_cache, key=lambda k: _cache[k][1])[:5000]:
                del _cache[k]
        try:
            CACHE.write_text(json.dumps(_cache), "utf-8")
        except OSError:
            pass
    return good or None


def disable_rule(name):
    cfg = config.load()
    lst = cfg.setdefault("exclusions", {}).setdefault("disabled_rules", [])
    if name and name not in lst:
        lst.append(name)
        config.save(cfg)
    _rules["mtime"] = None
