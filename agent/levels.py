"""Protection levels: one click sets every protection setting to a preset.

off      - No protection: everything off (for troubleshooting only)
normal   - Balanced: real-time + web + ransomware protection, signatures every 6 h
hardcore - Aggressive: high heuristics, exploit rules, ads/trackers blocked, auto security patches
pentagon - Maximum: also blocks suspicious (heuristic) programs before they run, kills ransomware
           instantly, DNS fails closed, installs every update automatically. Expect false positives.
The VPN is never touched by a level. Changing any setting by hand makes the level "custom".
"""
import copy
import logging
import threading

import config
import store

log = logging.getLogger("levels")
ALL_RULES = ["office_child", "pdf_child", "browser_child", "ps_cradle", "ps_encoded_hidden",
             "lolbin_download", "script_attachment", "lsass_dump"]
MODULE_IDS = ["realtime", "malware", "web", "ransomware", "exploit", "patch", "firewall"]


def _rules(mode):
    return {k: mode for k in ALL_RULES}


PRESETS = {
    "off": {
        "label": "No protection", "tagline": "Everything off",
        "desc": "Turns off all protection. Only for troubleshooting - your PC is unprotected.",
        "values": {
            "realtime": {"enabled": False, "process_monitor": False, "watch_removable": False},
            "actions": {"auto_quarantine": False, "kill_process": False, "quarantine_heuristic_min_score": 0,
                        "block_heuristic_exec_score": 0},
            "modules": {"malware": {"enabled": False}, "web": {"enabled": False},
                        "ransomware": {"enabled": False}, "exploit": {"enabled": False},
                        "patch": {"enabled": False}},
        }},
    "normal": {
        "label": "Normal", "tagline": "Balanced (recommended)",
        "desc": "Real-time file, program and USB scanning, malicious-website blocking, ransomware protection "
                "(freezes and asks), vulnerability alerts. Very few false positives.",
        "values": {
            "realtime": {"enabled": True, "process_monitor": True, "watch_removable": True},
            "actions": {"auto_quarantine": True, "kill_process": True, "quarantine_heuristic_min_score": 0,
                        "block_heuristic_exec_score": 0},
            "scan": {"heuristic_level": 2, "archives": True, "packed": True},
            "schedule": {"update_every_hours": 6},
            "modules": {"malware": {"enabled": True},
                        "web": {"enabled": True, "fallback_dns": True, "block_browser_doh": True,
                                "feeds": {"hagezi_tif": True, "phishing_army": True, "ads": False}},
                        "ransomware": {"enabled": True, "action": "suspend", "burst_threshold": 10,
                                       "canaries": True, "block_recovery_tampering": True},
                        "exploit": {"enabled": False},
                        "patch": {"enabled": True, "auto_update": "off", "check_every_hours": 24}},
        }},
    "hardcore": {
        "label": "Hardcore", "tagline": "Aggressive",
        "desc": "Everything in Normal, plus high heuristics (suspicious files over score 100 quarantined), "
                "exploit-protection rules, ad & tracker blocking, signatures every 3 h and automatic "
                "updates for programs with known vulnerabilities.",
        "values": {
            "realtime": {"enabled": True, "process_monitor": True, "watch_removable": True},
            "actions": {"auto_quarantine": True, "kill_process": True, "quarantine_heuristic_min_score": 100,
                        "block_heuristic_exec_score": 0},
            "scan": {"heuristic_level": 3, "archives": True, "packed": True},
            "schedule": {"update_every_hours": 3},
            "modules": {"malware": {"enabled": True},
                        "web": {"enabled": True, "fallback_dns": True, "block_browser_doh": True,
                                "feeds": {"hagezi_tif": True, "phishing_army": True, "ads": True}},
                        "ransomware": {"enabled": True, "action": "suspend", "burst_threshold": 8,
                                       "canaries": True, "block_recovery_tampering": True},
                        "exploit": {"enabled": True, "rules": _rules("block"), "harden_apps": True,
                                    "driver_blocklist": True},
                        "patch": {"enabled": True, "auto_update": "security", "check_every_hours": 12}},
        }},
    "pentagon": {
        "label": "Pentagon", "tagline": "Maximum lockdown",
        "desc": "Everything in Hardcore, plus: suspicious programs (heuristic score 75+) are blocked before "
                "they run and quarantined, ransomware is killed instantly, DNS fails closed (no internet if "
                "the filter stops), hourly signature updates and every program auto-updated. "
                "Expect false positives.",
        "values": {
            "realtime": {"enabled": True, "process_monitor": True, "watch_removable": True},
            "actions": {"auto_quarantine": True, "kill_process": True, "quarantine_heuristic_min_score": 75,
                        "block_heuristic_exec_score": 75},
            "scan": {"heuristic_level": 3, "archives": True, "packed": True},
            "schedule": {"update_every_hours": 1},
            "modules": {"malware": {"enabled": True},
                        "web": {"enabled": True, "fallback_dns": False, "block_browser_doh": True,
                                "feeds": {"hagezi_tif": True, "phishing_army": True, "ads": True}},
                        "ransomware": {"enabled": True, "action": "kill", "burst_threshold": 5,
                                       "canaries": True, "block_recovery_tampering": True},
                        "exploit": {"enabled": True, "rules": _rules("block"), "harden_apps": True,
                                    "driver_blocklist": True},
                        "patch": {"enabled": True, "auto_update": "all", "check_every_hours": 6}},
        }},
}
# Windows Firewall guard (nAV never switches the Windows Firewall itself off)
_FW = {"off": {"enabled": False, "public_shields": False},
       "normal": {"enabled": True, "enforce": True, "alert_new_rules": True, "log_blocked": True, "public_shields": False},
       "hardcore": {"enabled": True, "enforce": True, "alert_new_rules": True, "log_blocked": True, "public_shields": False},
       "pentagon": {"enabled": True, "enforce": True, "alert_new_rules": True, "log_blocked": True, "public_shields": True}}
for _k, _v in _FW.items():
    PRESETS[_k]["values"]["modules"]["firewall"] = _v
    # Registry Defender: off only at "No protection"; elsewhere hijacks and tampering are reverted
    PRESETS[_k]["values"]["modules"]["registry"] = {"enabled": _k != "off", "mode": "protect"}
    PRESETS[_k]["values"]["modules"]["changes"] = {"enabled": _k != "off"}
    PRESETS[_k]["values"]["modules"]["winsec"] = {"enabled": _k != "off"}
PRESETS["normal"]["desc"] += " Firewall guard keeps Windows Firewall on and logs blocked connections."
PRESETS["pentagon"]["desc"] += " On public networks all incoming connections are blocked (shields up)."

ORDER = ["off", "normal", "hardcore", "pentagon"]


def _matches(cur, want):
    for k, v in want.items():
        if isinstance(v, dict) and k != "rules":
            if not isinstance(cur.get(k), dict) or not _matches(cur[k], v):
                return False
        elif k == "rules":
            have = dict({r: "block" for r in ALL_RULES}, **(cur.get(k) or {}))
            if any(have.get(r) != m for r, m in v.items()):
                return False
        elif cur.get(k) != v:
            return False
    return True


def _put(cur, want):
    for k, v in want.items():
        if isinstance(v, dict) and k != "rules" and isinstance(cur.get(k), dict):
            _put(cur[k], v)
        else:
            cur[k] = copy.deepcopy(v)


def detect(cfg=None):
    cfg = cfg or config.load()
    for lid in reversed(ORDER):
        if _matches(cfg, PRESETS[lid]["values"]):
            return lid
    return "custom"


def describe():
    cur = detect()
    return {"current": cur, "levels": [{"id": k, "label": PRESETS[k]["label"], "tagline": PRESETS[k]["tagline"],
                                        "desc": PRESETS[k]["desc"]} for k in ORDER]}


def apply(agent, level):
    if level not in PRESETS:
        raise ValueError("unknown protection level " + level)
    cfg = config.load()
    before = copy.deepcopy(cfg)
    _put(cfg, PRESETS[level]["values"])
    cfg["protection_level"] = level
    config.save(cfg)
    changed = []

    def diff(a, b, path=""):
        for k in set(a) | set(b):
            if isinstance(a.get(k), dict) and isinstance(b.get(k), dict):
                diff(a[k], b[k], path + k + ".")
            elif a.get(k) != b.get(k):
                changed.append(path + k)
    diff(before, cfg)

    def work():
        mgr = agent.modules
        for mid in MODULE_IDS:
            m = mgr.mods.get(mid)
            if not m:
                continue
            want = m.enabled()
            try:
                if want and not m.running:
                    mgr._start(m)
                elif not want and m.running:
                    mgr._stop(m)
                elif m.running and mid != "realtime":
                    mgr._restart_settings(m)
            except Exception:
                log.exception("level %s: module %s", level, mid)
        try:
            agent.apply_config()
        except Exception:
            log.exception("apply config")
        import actions
        actions.notify("Protection level: " + PRESETS[level]["label"],
                       "%d setting(s) changed. %s" % (len(changed), PRESETS[level]["tagline"]), "protection",
                       "warning" if level in ("off",) else "info")
    store.add_event("info", "warning" if level == "off" else "info",
                    "Protection level set to " + PRESETS[level]["label"], "", "user", {"changed": changed[:60]})
    threading.Thread(target=work, daemon=True, name="level-apply").start()
    return {"ok": True, "level": level, "changed": changed}
