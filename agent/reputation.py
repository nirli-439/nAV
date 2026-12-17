"""File reputation: what 70+ antivirus engines say about a file (VirusTotal), by SHA-256.

Only the hash is sent - files are never uploaded. Needs the user's own free key (4 lookups a minute, 500 a day);
answers are cached. The reply is reduced to numbers and the threat label: names in it are chosen by uploaders.
"""
import collections
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request

import config

log = logging.getLogger("reputation")
API = "https://www.virustotal.com/api/v3/files/"
CACHE = config.DATA_DIR / "reputation.json"
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
PER_MINUTE, PER_DAY = 4, 450
_lock = threading.Lock()
_recent = collections.deque()                   # times of the last lookups
_state = {"blocked_until": 0}
try:
    _cache = json.loads(CACHE.read_text("utf-8"))
except (OSError, ValueError):
    _cache = {}


def key():
    return (config.load().get("reputation") or {}).get("virustotal_key", "")


def _fetch(sha, k):
    """Returns the reduced answer; raises urllib errors."""
    req = urllib.request.Request(API + sha, headers={"x-apikey": k, "User-Agent": "nAV", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            a = json.loads(r.read(8 << 20))["data"]["attributes"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"status": "unknown"}
        raise
    s = {n: int(v) for n, v in (a.get("last_analysis_stats") or {}).items()}
    label = str((a.get("popular_threat_classification") or {}).get("suggested_threat_label") or "")
    day = lambda t: time.strftime("%Y-%m-%d", time.gmtime(int(t))) if t else ""
    return {"status": "known", "malicious": s.get("malicious", 0), "suspicious": s.get("suspicious", 0),
            "engines": sum(s.get(n, 0) for n in ("malicious", "suspicious", "undetected", "harmless")),
            "label": re.sub(r"[^\w.\-/:]", "", label)[:60], "first_seen": day(a.get("first_submission_date")),
            "last_checked": day(a.get("last_analysis_date"))}


def cached(sha):
    c = _cache.get((sha or "").lower())
    if not c:
        return None
    days = 1 if c["status"] == "unknown" else 30 if c.get("malicious", 0) > 4 else 7
    return c if time.time() - c["t"] < days * 86400 else None


def _slot(wait):
    """Keep to the free plan's limits; waits up to 'wait' seconds for a free slot."""
    end = time.time() + wait
    while True:
        with _lock:
            now = time.time()
            while _recent and now - _recent[0] > 86400:
                _recent.popleft()
            minute = [t for t in _recent if now - t < 61]
            if now < _state["blocked_until"] or len(_recent) >= PER_DAY:
                return False
            if len(minute) < PER_MINUTE:
                _recent.append(now)
                return True
            ready = minute[-PER_MINUTE] + 61
        if ready > end:
            return False
        time.sleep(min(2, max(0.1, ready - now)))


def lookup(sha, wait=0):
    """{"status": "known", malicious, engines, ...} | {"status": "unknown"} | {"status": "not checked", "reason"}"""
    sha = (sha or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError("needs a SHA-256")
    c = cached(sha)
    if c:
        return c
    k = key()
    if not k:
        return {"status": "not checked", "reason": "no VirusTotal key set"}
    if not _slot(wait):
        return {"status": "not checked", "reason": "lookup limit reached, try again later"}
    try:
        r = dict(_fetch(sha, k), t=time.time())
    except urllib.error.HTTPError as e:
        if e.code == 429:
            _state["blocked_until"] = time.time() + 3600
        return {"status": "not checked", "reason": {401: "VirusTotal rejected the key", 429: "VirusTotal's daily limit is used up"}
                .get(e.code, "VirusTotal error %d" % e.code)}
    except Exception as e:
        log.info("virustotal: %s", e)
        return {"status": "not checked", "reason": "could not reach VirusTotal"}
    with _lock:
        _cache[sha] = r
        if len(_cache) > 5000:
            for x in sorted(_cache, key=lambda x: _cache[x]["t"])[:1000]:
                del _cache[x]
        try:
            tmp = CACHE.with_suffix(".tmp")
            tmp.write_text(json.dumps(_cache), "utf-8")
            tmp.replace(CACHE)
        except OSError:
            pass
    return r


def set_key(k):
    """Try the key on the EICAR test file, then save it. An empty key turns lookups off."""
    k = (k or "").strip()
    if k:
        if not re.fullmatch(r"[0-9A-Za-z]{32,128}", k):
            raise ValueError("that doesn't look like a VirusTotal API key")
        try:
            _fetch(EICAR, k)
        except urllib.error.HTTPError as e:
            if e.code != 429:                   # out of quota, but a real key
                raise ValueError("VirusTotal rejected the key" if e.code in (401, 403) else "VirusTotal error %d" % e.code)
        except (OSError, KeyError) as e:
            raise RuntimeError("could not reach VirusTotal: %s" % e)
    cfg = config.load()
    cfg.setdefault("reputation", {})["virustotal_key"] = k
    config.save(cfg)
    _state["blocked_until"] = 0


def status():
    now = time.time()
    return {"key": bool(key()), "today": sum(1 for t in _recent if now - t < 86400), "limit": PER_DAY,
            "blocked_until": _state["blocked_until"]}
