"""Shared paths and settings for the nAV agent."""
import json
import os
import threading
import time
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parent
ROOT = AGENT_DIR.parent
# Installed layout (Program Files\nAV\bin) or dev layout (repo\build\Release)
BIN_DIR = Path(os.environ.get("AKAV_BIN", ROOT / "bin" if (ROOT / "bin" / "akesoav.dll").exists()
                              else ROOT / "build" / "Release"))
DLL_PATH = BIN_DIR / "akesoav.dll"
ENGINE_CONFIG_DIR = ROOT / "config"          # heuristic weight JSONs
PYAKAV_DIR = ROOT / "bindings" / "python"

DATA_DIR = Path(os.environ.get("AKAV_DATA", Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "nAV"))
SIG_DIR = DATA_DIR / "signatures"
FEED_DIR = DATA_DIR / "feeds"
CUSTOM_DIR = DATA_DIR / "custom"               # user .yar rules + hashes.txt
QUARANTINE_DIR = DATA_DIR / "Quarantine"
LOG_DIR = DATA_DIR / "logs"
DB_PATH = DATA_DIR / "akeso.db"
CONFIG_PATH = DATA_DIR / "config.json"
CURRENT_PTR = SIG_DIR / "current.txt"         # name of the active db file (db-<version>.akavdb)
FALLBACK_DB = ROOT / "testdata" / "test.akavdb"

for _d in (DATA_DIR, SIG_DIR, FEED_DIR, CUSTOM_DIR, LOG_DIR):
    _d.mkdir(parents=True, exist_ok=True)

HOME = Path.home()
_env = os.environ.get

DEFAULTS = {
    "realtime": {
        "enabled": True,
        "watch_paths": [str(HOME), "C:\\ProgramData", "C:\\Users\\Public", "C:\\Windows\\Temp"],
        "watch_removable": True,
        "process_monitor": True,
        "max_file_mb": 200,
        "settle_seconds": 1.0,
        "exclude_paths": [
            str(DATA_DIR),
            str(ROOT / "testdata"),          # engine test samples (EICAR)
            str(HOME / "AppData" / "Local" / "Microsoft" / "Windows" / "Explorer"),
            str(HOME / "AppData" / "Local" / "Microsoft" / "Windows" / "WebCache"),
            str(HOME / "AppData" / "Local" / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache"),
            str(HOME / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default" / "Cache"),
            str(HOME / "AppData" / "Local" / "Temp" / "claude"),
            str(HOME / ".claude" / "projects"),     # Claude Code transcripts (huge, constantly appended)
            "C:\\ProgramData\\Microsoft\\Windows Defender",
            "C:\\ProgramData\\Microsoft\\Search",
            "C:\\ProgramData\\Microsoft\\Diagnosis",
            "C:\\ProgramData\\Packages",
        ],
        "exclude_dir_names": [".git", "node_modules", "__pycache__", ".venv", "venv"],
    },
    "actions": {
        "auto_quarantine": True,          # signature / YARA / hash matches
        "kill_process": True,             # terminate processes running a detected file
        "quarantine_heuristic_min_score": 0,   # 0 = never auto-quarantine heuristic-only hits
        "block_heuristic_exec_score": 0,       # driver: also block heuristic hits >= this before they run (0 = off)
        "notify": True,
    },
    "scan": {"heuristic_level": 2, "archives": True, "packed": True, "max_file_mb": 200},
    "schedule": {
        "quick_scan_time": "12:30",                 # daily, local time ("" = off)
        "full_scan_day": "sun", "full_scan_time": "02:00",   # weekly ("" = off)
        "update_every_hours": 6,
        "quick_scan_paths": [
            str(HOME / "Downloads"), str(HOME / "Desktop"), str(HOME / "Documents"),
            _env("TEMP", str(HOME / "AppData" / "Local" / "Temp")), _env("APPDATA", ""),
            str(HOME / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"),
            "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
            "C:\\Users\\Public",
        ],
    },
    "signatures": {
        "yara_forge": True,
        "virusshare_lists": 25,           # newest N VirusShare MD5 lists (~131k hashes each)
        "malwarebazaar_auth_key": "",     # free key from https://auth.abuse.ch/
    },
    "trusted_signers": ["Microsoft Corporation", "Microsoft Windows", "Python Software Foundation"],
    # apply to every scanner (real-time, process monitor, driver, scheduled/manual scans)
    "exclusions": {
        "items": [],                      # yours, from Settings → Exclusions: {id, type, value, scope: all|scan|watch}
        "trusted_paths": [],              # folders whose files are always trusted (your own apps)
        "skip_patterns": [                # never scanned (wildcards, matched on the full path)
            "*\\PSReadLine\\*_history.txt",   # PowerShell command history: plain text, changes constantly
        ],
        "ignore_foreign_platform_rules": True,   # Linux/macOS YARA rules only count on ELF/Mach-O/scripts
    },
    "web": {"port": 8765},
    # pop-up alerts per category (everything is also kept in the dashboard's notification list)
    # suspicious_min_score: heuristic score that earns a pop-up (lower = bell list only)
    "notifications": {"popups": True, "popup_info": False, "suspicious_min_score": 90, "threats": True, "scans": True, "updates": True, "modules": True,
                      "protection": True, "web": True, "vpn": True, "privacy": True, "ai": True, "soc": True, "changes": True},
    "reputation": {"virustotal_key": ""},      # free key from virustotal.com: file hashes are looked up, files never sent
    "ui": {"splash_on_startup": True},
    # nAV itself: install = download + install new GitHub releases automatically | notify | off
    "app_update": {"mode": "install", "check_every_hours": 6, "repo": "nirli-439/nAV"},
    # add-on protection modules (Real-Time Protection uses realtime.enabled)
    "modules": {
        "malware": {"enabled": True},
        "web": {"enabled": False, "upstream": "quad9", "fallback_dns": True, "block_browser_doh": True,
                "notify": True, "allow_domains": [], "block_domains": [], "dns_log": True, "dns_log_days": 7,
                "feeds": {"hagezi_tif": True, "phishing_army": True, "urlhaus": True, "threatfox": True,
                          "ads": False}},
        "ransomware": {"enabled": False, "folders": [], "canaries": True, "burst_threshold": 10,
                       "burst_window_s": 20, "action": "suspend", "block_recovery_tampering": True,
                       "snapshot_every_hours": 24, "snapshots_keep": 7, "snapshot_volumes": ["C:\\"],
                       "trusted_programs": []},
        "exploit": {"enabled": False, "rules": {}, "harden_apps": True, "driver_blocklist": True,
                    "allow_programs": []},
        "changes": {"enabled": True, "check_seconds": 60},
        "winsec": {"enabled": True, "check_minutes": 10, "accepted": [],   # accepted: warnings the user decided to live with
                   "profile": "baseline"},                               # alignment target: baseline | hardened | strict
        "registry": {"enabled": True, "mode": "protect"},          # protect = revert hijacks | alert
        "ai": {"enabled": True, "scan_every_minutes": 30},
        # off until the user turns it on: it sends security metadata to Anthropic and uses their Claude plan
        "soc": {"enabled": False, "model": "sonnet", "triage": True, "brief": True, "hunt_every_hours": 6,
                "max_runs_per_day": 12},
        "privacy": {"enabled": True, "remote_monitor": True, "remote_alert_off": [], "webcam_monitor": False},
        "vpn": {"enabled": True, "auto_connect": "", "use_web_dns": True},
        "patch": {"enabled": True, "auto_update": "off", "check_every_hours": 24, "notify": True,
                  "nvd_api_key": "", "ignore": []},
        "firewall": {"enabled": True, "enforce": True, "alert_new_rules": True, "log_blocked": True,
                     "log_allowed": False, "log_kb": 16384, "public_shields": False, "check_seconds": 60},
        "tools": {"enabled": True},
        "identity": {"enabled": True, "emails": [], "check_every_hours": 24},
    },
}

_lock = threading.Lock()


def _merge(base, over):
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def load():
    try:
        user = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        user = {}
    return _merge(DEFAULTS, user)


def save(cfg):
    with _lock:
        tmp = CONFIG_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        for i in range(20):                  # fails while another thread or program has the file open
            try:
                tmp.replace(CONFIG_PATH)
                break
            except PermissionError:
                if i == 19:
                    raise
                time.sleep(0.05)


def current_db():
    """Active signature DB. Versioned files are used because a DB that scan workers
    have memory-mapped cannot be replaced in place on Windows."""
    try:
        p = SIG_DIR / CURRENT_PTR.read_text().strip()
        if p.exists():
            return p
    except OSError:
        pass
    legacy = SIG_DIR / "current.akavdb"
    return legacy if legacy.exists() else None


def active_db():
    return current_db() or FALLBACK_DB
