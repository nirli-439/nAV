r"""Signature updater: downloads feeds and compiles C:\ProgramData\nAV\signatures\current.akavdb

Sources
  * YARA Forge "core" rule package (github.com/YARAHQ/yara-forge) - validated rule by
    rule against the engine's own libyara; rules it cannot compile are dropped.
  * VirusShare MD5 hash lists (newest N lists, immutable files, cached).
  * MalwareBazaar (abuse.ch) recent SHA-256 export - needs a free Auth-Key; hashes are
    accumulated locally so the set keeps growing between updates.
  * Custom: custom/*.yar and custom/hashes.txt ("<md5|sha256> [name]" per line).

Run standalone:  python agent/updater.py
"""
import csv
import ctypes
import io
import json
import re
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config  # noqa: E402
import sigbuild  # noqa: E402

UA = {"User-Agent": "nAV-Updater/1.0"}
YARA_FORGE_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
VIRUSSHARE_INDEX = "https://virusshare.com/hashes"
VIRUSSHARE_FILE = "https://virusshare.com/hashfiles/{name}"
MB_RECENT = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
STATUS_PATH = config.SIG_DIR / "status.json"
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
RULE_START = re.compile(r"^\s*((private|global)\s+)*rule\s+[A-Za-z_][A-Za-z0-9_]*", re.M)


def log(msg, cb=None):
    line = time.strftime("%H:%M:%S ") + msg
    print(line, flush=True)
    if cb:
        cb(msg)


def fetch(url, timeout=120):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


# ---------------------------------------------------------------- YARA
def _validator():
    dll = ctypes.CDLL(str(config.DLL_PATH))
    fn = dll.akav_yara_validate
    fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_int)]
    fn.restype = ctypes.c_int
    return fn


def split_rules(src):
    """-> (header_lines:list[str], rules:list[list[str]]) header = imports/comments before 1st rule."""
    lines = src.splitlines(keepends=True)
    starts = [i for i, l in enumerate(lines) if RULE_START.match(l)]
    if not starts:
        return lines, []
    header = lines[:starts[0]]
    rules = [lines[s:e] for s, e in zip(starts, starts[1:] + [len(lines)])]
    return header, rules


def sanitize_yara(src, cb=None, max_iter=3000):
    """Drop rules (or import lines) the engine's libyara can't compile. Returns (source, kept, dropped)."""
    validate = _validator()
    header, rules = split_rules(src)
    dropped = []
    err = ctypes.create_string_buffer(512)
    line = ctypes.c_int()
    for _ in range(max_iter):
        text = "".join(header) + "".join("".join(r) for r in rules)
        if validate(text.encode("utf-8", "replace"), err, 512, ctypes.byref(line)) == 0:
            return text, len(rules), dropped
        ln = line.value - 1  # 0-based
        if ln < 0:
            raise RuntimeError("YARA validation failed without a line: " + err.value.decode(errors="replace"))
        if ln < len(header):
            dropped.append("header: " + header[ln].strip() + " -> " + err.value.decode(errors="replace"))
            del header[ln]
            continue
        pos = len(header)
        for i, r in enumerate(rules):
            if pos <= ln < pos + len(r):
                name = r[0].strip()[:80]
                dropped.append(name + " -> " + err.value.decode(errors="replace"))
                del rules[i]
                break
            pos += len(r)
        else:  # error past the end - drop the last rule
            dropped.append("tail -> " + err.value.decode(errors="replace"))
            rules.pop()
    raise RuntimeError("Too many YARA errors")


def get_yara_forge(cb=None):
    cache = config.FEED_DIR / "yara-forge-core.yar"
    try:
        data = fetch(YARA_FORGE_URL)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            name = next(n for n in z.namelist() if n.endswith(".yar"))
            cache.write_bytes(z.read(name))
        log("YARA Forge: downloaded %d KB" % (cache.stat().st_size // 1024), cb)
    except Exception as e:
        log("YARA Forge download failed (%s); using cached copy" % e, cb)
    return cache.read_text(encoding="utf-8", errors="replace") if cache.exists() else ""


# ---------------------------------------------------------------- hashes
def get_virusshare(n, cb=None):
    folder = config.FEED_DIR / "virusshare"
    folder.mkdir(exist_ok=True)
    names = []
    try:
        html = fetch(VIRUSSHARE_INDEX, 60).decode("utf-8", "replace")
        names = sorted(set(re.findall(r"VirusShare_\d+\.md5", html)))[-n:]
    except Exception as e:
        log("VirusShare index failed (%s); using cached lists" % e, cb)
    for name in names:
        p = folder / name
        if not p.exists():
            try:
                p.write_bytes(fetch(VIRUSSHARE_FILE.format(name=name), 180))
                log("VirusShare: got " + name, cb)
                time.sleep(1)  # be polite
            except Exception as e:
                log("VirusShare %s failed: %s" % (name, e), cb)
    keep = set(names) if names else None
    md5 = {}
    for p in sorted(folder.glob("VirusShare_*.md5"))[-n:]:
        if keep and p.name not in keep:
            continue
        for line in p.read_text(errors="ignore").splitlines():
            line = line.strip()
            if len(line) == 32 and not line.startswith("#"):
                md5[line.lower()] = "VirusShare.Malware"
    return md5


def get_malwarebazaar(key, cb=None):
    store = config.FEED_DIR / "malwarebazaar.json"
    known = json.loads(store.read_text()) if store.exists() else {}
    if key:
        try:
            raw = fetch(MB_RECENT.format(key=key), 120).decode("utf-8", "replace")
            rows = csv.reader(l for l in raw.splitlines() if l and not l.startswith("#"))
            added = 0
            for row in rows:
                row = [c.strip().strip('"') for c in row]
                sha = next((c for c in row if len(c) == 64 and HEX_RE.match(c)), None)
                if not sha:
                    continue
                fam = row[8] if len(row) > 8 and row[8] not in ("", "n/a") else (row[6] if len(row) > 6 else "")
                fam = re.sub(r"[^A-Za-z0-9_.-]", "", fam)[:60] or "Generic"
                if sha.lower() not in known:
                    added += 1
                known[sha.lower()] = "MalwareBazaar." + fam
            store.write_text(json.dumps(known))
            log("MalwareBazaar: %d new, %d total" % (added, len(known)), cb)
        except Exception as e:
            log("MalwareBazaar fetch failed: %s" % e, cb)
    return known


def get_custom(cb=None):
    md5, sha, yar = {}, {}, []
    hf = config.CUSTOM_DIR / "hashes.txt"
    if hf.exists():
        for line in hf.read_text(errors="ignore").splitlines():
            parts = line.split(None, 1)
            if not parts or parts[0].startswith("#") or not HEX_RE.match(parts[0]):
                continue
            name = ("Custom." + parts[1].strip()) if len(parts) > 1 else "Custom.Blocked"
            (md5 if len(parts[0]) == 32 else sha if len(parts[0]) == 64 else {})[parts[0].lower()] = name
    for p in sorted(config.CUSTOM_DIR.glob("*.yar")) + sorted(config.CUSTOM_DIR.glob("*.yara")):
        yar.append(p.read_text(encoding="utf-8", errors="replace"))
    return md5, sha, "\n".join(yar)


SELFTEST_RULE = '\nrule Akeso_SelfTest_YARA {\n  meta: description = "AkesoAV YARA self-test string"\n  strings: $a = "AKESO-YARA-SELFTEST-7f3a"\n  condition: $a in (0..64)\n}\n'


# ---------------------------------------------------------------- main
def update(cb=None):
    cfg = config.load()["signatures"]
    t0 = time.time()
    status = {"started": t0, "sources": {}, "errors": []}
    md5, sha = {}, {}
    yara_parts = []
    if cfg.get("yara_forge", True):
        yara_parts.append(get_yara_forge(cb))
    if cfg.get("virusshare_lists", 0):
        vs = get_virusshare(int(cfg["virusshare_lists"]), cb)
        md5.update(vs)
        status["sources"]["virusshare_md5"] = len(vs)
    mb = get_malwarebazaar(cfg.get("malwarebazaar_auth_key", "").strip(), cb)
    sha.update(mb)
    status["sources"]["malwarebazaar_sha256"] = len(mb)
    cm, cs, cy = get_custom(cb)
    md5.update(cm); sha.update(cs)
    status["sources"]["custom_hashes"] = len(cm) + len(cs)
    yara_parts.append(cy)
    yara_parts.append(SELFTEST_RULE)

    log("Validating YARA rules against engine...", cb)
    ysrc, kept, dropped = sanitize_yara("\n".join(p for p in yara_parts if p), cb)
    status["sources"]["yara_rules"] = kept
    status["yara_dropped"] = dropped[:200]
    status["yara_dropped_count"] = len(dropped)
    log("YARA: %d rules kept, %d dropped" % (kept, len(dropped)), cb)

    tmp = config.SIG_DIR / "building.akavdb"
    stats = sigbuild.build(md5, sha, ysrc, str(tmp))
    # verify it loads before swapping in
    sys.path.insert(0, str(config.PYAKAV_DIR))
    from pyakav import AkesoAV
    with AkesoAV(dll_path=str(config.DLL_PATH), db_path=str(tmp)) as av:
        r = av.scan_buffer(b"# AKESO-YARA-SELFTEST-7f3a bye", name="selftest.txt")
        if not r.found:
            raise RuntimeError("Self-test failed: new database did not detect YARA self-test string")
    version = time.strftime("%Y%m%d.%H%M%S")
    final = config.SIG_DIR / ("db-%s.akavdb" % version)
    tmp.replace(final)
    prev = config.current_db()
    config.CURRENT_PTR.write_text(final.name)
    # keep current + previous; older files are deleted once no worker maps them
    keep = {final.name, prev.name if prev else ""}
    for old in config.SIG_DIR.glob("*.akavdb"):
        if old.name not in keep and old.name != "building.akavdb":
            try:
                old.unlink()
            except OSError:
                pass
    status.update(finished=time.time(), seconds=round(time.time() - t0, 1), stats=stats,
                  version=version, size=final.stat().st_size, previous=prev.name if prev else None)
    STATUS_PATH.write_text(json.dumps(status, indent=1))
    log("Database ready: %s signatures (%d MB) in %.0fs" % (stats["total"], status["size"] >> 20, status["seconds"]), cb)
    return status


def read_status():
    try:
        return json.loads(STATUS_PATH.read_text())
    except Exception:
        return None


if __name__ == "__main__":
    update()
