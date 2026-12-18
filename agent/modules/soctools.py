"""What the SOC Analyst can look at: read-only tools, served to Claude Code over MCP.

None of them changes anything, none returns file contents, and secrets on command lines are masked.
Arguments come from a language model that reads attacker-controlled names: treat them as hostile.
"""
import collections
import ctypes
import json
import os
import re
import time

import psutil

import actions
import config
import exclusions
import fpdb
import reputation
import store
from . import ps_json, signer_of

MAX_REPLY = 24000
WIN = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep
EXEC_EXT = (".exe", ".dll", ".msi", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
            ".lnk", ".jar", ".iso", ".img", ".sys", ".com", ".cpl")
_SECRETS = [
    (re.compile(r"(?i)((?:pass(?:word|wd)?|pwd|token|secret|api[_-]?key|auth(?:orization)?|bearer|credential)s?"
                r"[\"']?(?:\s*[=:]\s*|\s+)[\"']?)(?:bearer\s+)?[^\s\"',;&]+"), r"\1***"),
    (re.compile(r"\b(sk-|ghp_|gho_|github_pat_|xox[abp]-|AKIA|eyJ)[\w\-.]{8,}"), r"\1***"),
    (re.compile(r"(://[^/\s:@]+:)[^@\s/]+@"), r"\1***@"),
]


def redact(s):
    for rx, to in _SECRETS:
        s = rx.sub(to, s)
    return s


def local_path(p):
    """Only plain paths on this PC's drives: a UNC path would send the user's login hash to that server."""
    p = str(p or "").strip().strip('"').replace("/", "\\")
    if not re.match(r"^[A-Za-z]:\\", p) or ":" in p[2:]:
        raise ValueError("needs a full local path such as C:\\folder\\file.exe")
    p = os.path.normpath(p)
    if ctypes.windll.kernel32.GetDriveTypeW(p[:3]) == 4:
        raise ValueError("network drives are not inspected")
    return p


def num(v, default, lo, hi):
    try:
        return max(lo, min(hi, float(v)))
    except (TypeError, ValueError):
        return default


_signed = {}


def signed(path):
    try:
        k = (path, os.stat(path).st_mtime_ns)
    except OSError:
        return None
    if k not in _signed:
        if len(_signed) > 4000:
            _signed.clear()
        _signed[k] = actions.validly_signed(path)
    return _signed[k]


def t(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else ""


# ---------------------------------------------------------------- tools
def protection_status(agent, a):
    s = agent.state()
    rt = s["realtime"]
    return {"nav_version": s["version"], "level": s["level"], "elevated": s["admin"],
            "realtime_active": rt["active"], "process_monitor": rt["process_monitor"],
            "kernel_driver": s["driver"], "modules": s["modules"], "signatures": s["signatures"]["status"].get("stats"),
            "signatures_updated": t(s["signatures"]["status"].get("finished")),
            "signature_errors": s["signatures"]["status"].get("errors"),
            "recent_scans": [dict(x, started=t(x["started"]), finished=t(x["finished"])) for x in store.scans(5)],
            "quarantine": [{k: e.get(k) for k in ("original_path", "malware_name", "sha256")}
                           for e in actions.quarantine_list()[:30]],
            "user_disabled_rules": config.load().get("exclusions", {}).get("disabled_rules", []),
            "user_exclusions": [{k: i.get(k) for k in ("type", "value", "scope", "note")} for i in exclusions.items()]}


def events(agent, a):
    rows = store.events(int(num(a.get("limit"), 80, 1, 200)), None, time.time() - num(a.get("hours"), 24, 1, 720) * 3600)
    q = str(a.get("contains") or "").lower()
    return [{"id": e["id"], "time": t(e["ts"]), "kind": e["kind"], "severity": e["severity"], "title": e["title"],
             "path": e["path"], "source": e["source"],
             "detail": {k: v for k, v in e["detail"].items() if v not in (None, "", [], {})}}
            for e in rows if e["kind"] != "soc" and (not q or q in (e["title"] + " " + e["path"]).lower())]   # not its own old reports


def _version_info(p):
    import win32api
    out = {}
    try:
        lang, cp = win32api.GetFileVersionInfo(p, "\\VarFileInfo\\Translation")[0]
        for k in ("CompanyName", "ProductName", "FileDescription", "FileVersion", "OriginalFilename"):
            v = win32api.GetFileVersionInfo(p, "\\StringFileInfo\\%04X%04X\\%s" % (lang, cp, k))
            if v:
                out[k] = v
    except Exception:
        pass
    return out


def file_info(agent, a):
    p = local_path(a.get("path"))
    if not os.path.isfile(p):
        return {"path": p, "exists": False, "quarantined": any(
            os.path.normcase(e.get("original_path", "")) == os.path.normcase(p) for e in actions.quarantine_list())}
    st = os.stat(p)
    out = {"path": p, "exists": True, "size": st.st_size, "created": t(st.st_ctime), "modified": t(st.st_mtime)}
    if st.st_size < 1 << 30:
        out["sha256"] = actions.sha256_file(p)
        out["known_legitimate_nsrl"] = bool(fpdb.known_good(out["sha256"]))
        out["allowed_by_user"] = out["sha256"] in {x["sha256"] for x in store.allowlist()}
    try:
        out["signature_status"], out["signer"] = signer_of(p)
    except Exception as e:
        out["signature_status"] = "check failed: %s" % e
    if "sha256" in out:
        # the user's own signed programs and NSRL files don't need a lookup: less sent out, and the free plan is small
        fine = out["known_legitimate_nsrl"] or out.get("signature_status") == "Valid"
        out["virustotal"] = reputation.cached(out["sha256"]) or {"status": "not checked", "reason": "signed or known legitimate"} \
            if fine else reputation.lookup(out["sha256"], wait=25)
    out["version_info_unverified"] = _version_info(p)        # anyone can write these, unlike the signature
    try:
        with open(p + ":Zone.Identifier", encoding="utf-8", errors="replace") as f:
            z = dict(x.split("=", 1) for x in f.read(4096).splitlines() if "=" in x)
        out["downloaded_from"] = z.get("HostUrl", "").split("?")[0] or "internet"
    except OSError:
        pass
    n = os.path.normcase(p)
    out["running_pids"] = [x for x in actions.all_pids() if os.path.normcase(actions.process_image(x) or "") == n][:10]
    out["nav_history"] = [{"time": t(e["ts"]), "title": e["title"], "source": e["source"]}
                          for e in store.events(2000) if os.path.normcase(e["path"] or "") == n][:15]
    return out


def scan_file(agent, a):
    p = local_path(a.get("path"))
    if not os.path.isfile(p):
        raise ValueError("not a file")
    r = agent.scan_pool.scan(p, dict(config.load()["scan"]), timeout=90)
    return r.get("result") if r.get("ok") else {"error": r.get("error", "scan failed")}


def processes(agent, a):
    q, groups = str(a.get("contains") or "").lower(), {}
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]):
        i = p.info
        exe, cmd = i["exe"] or "", redact(" ".join(i["cmdline"] or []))[:400]
        if q and q not in (i["name"] + " " + exe + " " + cmd).lower():
            continue
        g = groups.setdefault(exe or i["name"], {"name": i["name"], "exe": exe, "pids": [], "count": 0, "parents": set(),
                                                 "user": (i["username"] or "").split("\\")[-1],
                                                 "started": t(i["create_time"]), "commands": []})
        g["count"] += 1
        if len(g["pids"]) < 6:
            g["pids"].append(i["pid"])
        if cmd and cmd not in g["commands"] and len(g["commands"]) < (6 if q else 2):
            g["commands"].append(cmd if q else cmd[:200])
        try:
            g["parents"].add(psutil.Process(i["ppid"]).name())
        except psutil.Error:
            pass
    out = []
    for g in groups.values():
        g["parents"] = sorted(g["parents"])[:5]
        system = os.path.normcase(g["exe"]).startswith(WIN)
        if not system and g["exe"]:
            g["embedded_signature_valid"] = signed(g["exe"])
        elif system and not q:
            g.pop("commands")                                # keep the overview short: look closer with contains=
        out.append(g)
    out.sort(key=lambda g: (os.path.normcase(g["exe"]).startswith(WIN), bool(g.get("embedded_signature_valid"))))
    return out


def connections(agent, a):
    import ipaddress
    out = collections.defaultdict(set)
    for c in psutil.net_connections(kind="inet"):
        if c.raddr and c.status == "ESTABLISHED" and ipaddress.ip_address(c.raddr.ip.split("%")[0]).is_global:
            out[c.pid].add("%s:%d" % (c.raddr.ip, c.raddr.port))
    rows = []
    for pid, r in out.items():
        exe = actions.process_image(pid) or ""
        rows.append({"pid": pid, "exe": exe, "remote": sorted(r)[:12], "remote_count": len(r),
                     "embedded_signature_valid": signed(exe) if exe else None})
    return rows


def persistence(agent, a):
    from . import regdefender
    out = {"registry": [{"where": k, "value": redact(str(v[1]))[:300]} for k, v in regdefender.snapshot().items()
                        if regdefender.category(k) == "autostart"], "startup_folder": [], "services": []}
    for d in (os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"),
              r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"):
        if os.path.isdir(d):
            out["startup_folder"] += [os.path.join(d, f) for f in os.listdir(d) if f.lower() != "desktop.ini"]
    for s in psutil.win_service_iter():
        try:
            i = s.as_dict()
        except Exception:
            continue
        b = i.get("binpath") or ""
        if os.path.normcase(b.strip('"')).startswith(WIN) or i.get("start_type") == "disabled":
            continue
        out["services"].append({"name": i["name"], "command": redact(b)[:260], "start": i.get("start_type"),
                                "status": i.get("status"), "user": i.get("username")})
    try:
        out["scheduled_tasks"] = [dict(x, run=redact(str(x.get("run") or ""))[:300]) for x in ps_json(
            "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } | "
            "ForEach-Object { $i = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue; [pscustomobject]@{ "
            "name=$_.TaskPath+$_.TaskName; author=$_.Author; level=[string]$_.Principal.RunLevel; created=[string]$_.Date; "
            "last_run=$(if ($i.LastRunTime) { $i.LastRunTime.ToString('s') }); last_result=$i.LastTaskResult; "
            "run=(($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' ; ') } }")]
    except Exception as e:
        out["scheduled_tasks"] = "failed: %s" % e
    return out


def recent_programs(agent, a):
    since, home, out = time.time() - num(a.get("hours"), 48, 1, 720) * 3600, str(config.HOME), []
    skip = {".git", "node_modules", "__pycache__", ".venv", "venv", "site-packages", "cache", "cache_data"}
    roots = [os.path.join(home, d) for d in ("Downloads", "Desktop", "Documents", r"AppData\Local\Temp",
                                             r"AppData\Roaming", r"AppData\Local\Programs")] + [r"C:\Users\Public"]
    end, partial = time.time() + 20, False
    for root in roots:
        for d, dirs, files in os.walk(root):
            if time.time() > end:
                partial = True
                break
            dirs[:] = [x for x in dirs if x.lower() not in skip]
            for f in files:
                if f.lower().endswith(EXEC_EXT):
                    p = os.path.join(d, f)
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    if max(st.st_ctime, st.st_mtime) >= since:
                        out.append((max(st.st_ctime, st.st_mtime), p, st.st_size))
    out.sort(reverse=True)
    return {"total": len(out), "search_stopped_early": partial,
            "files": [{"time": t(ts), "path": p, "size": n, "embedded_signature_valid":
                       signed(p) if p.lower().endswith((".exe", ".dll", ".msi", ".sys", ".scr")) else None}
                      for ts, p, n in out[:100]]}


def network_exposure(agent, a):
    from . import firewall
    fw = agent.modules.mods.get("firewall")
    rules = [{k: r[k] for k in ("id", "name", "protocol", "lport", "profiles", "app")} for r in firewall.read_rules()
             if r["enabled"] and r["dir"] == "in" and r["action"] == "allow" and r["store"] == "local" and not r["pkg"]
             and not r["group_raw"].startswith("@")]          # built-in Windows groups are judged by the safety checks
    return {"listening": [{k: x[k] for k in ("proto", "port", "ip", "process", "risky")} for x in firewall.listening()],
            "firewall": fw.status() if fw and fw.running else "firewall module off", "inbound_allow_rules": rules[:80]}


def recent_changes(agent, a):
    m = agent.modules.mods.get("changes")
    if not (m and m.running):
        return "Change Tracker is off"
    since = time.time() - num(a.get("hours"), 168, 1, 2160) * 3600
    s = m.status()

    def row(c, v):
        return {"kind": c["kind"], "name": c["name"], "target": c["key"], "risk": c.get("level", "high"), "why": c["why"],
                "run": redact(str((v or {}).get("run", "")))[:300], "as": (v or {}).get("as", ""), "program": c["program"]}
    log_ = sorted((c for c in s["log"] if c["t"] >= since), key=lambda c: ("high", "medium", "low").index(c["level"]))
    return {"changes": [dict(row(c, c["new"] or c["old"]), time=t(c["t"]), what=c["what"], while_nav_was_off=c["while_off"],
                             virustotal=c.get("reputation")) for c in log_[:60]],
            "already_here_and_risky": [row(c, c["value"]) for c in s["attention"][:30]]}


def windows_security(agent, a):
    m = agent.modules.mods.get("winsec")
    if not (m and m.running):
        return "Windows Security module is off"
    s = m.status()
    return {"checked": t(s["checked"]), "target_profile": s["profile"],
            "alignment": [{k: p[k] for k in ("name", "like", "score", "passed", "total", "accepted", "todo")} for p in s["profiles"]],
            "checks": [{k: c.get(k) for k in ("id", "area", "name", "state", "detail", "accepted", "tier")} for c in s["checks"]]}


def vulnerable_software(agent, a):
    m = agent.modules.mods.get("patch")
    if not (m and m.running):
        return "Software & Updates module is off"
    rows = sorted((r for r in m.rows() if r["cve_count"] or r["update"]), key=lambda r: (not r["kev"], -r["max_score"]))
    return [{k: r.get(k) for k in ("name", "version", "update", "cve_count", "max_score", "kev", "risk", "ignored")}
            for r in rows[:60]]


def blocked_domains(agent, a):
    m = agent.modules.mods.get("web")
    if not (m and m.running):
        return "Web Protection is off"
    r = m.query_log({"filter": "blocked", "limit": 100})      # blocked only: browsing history stays on this PC
    return {"blocked": r["rows"], "top_blocked": r["top_blocked"], "days_available": r["days"]}


def ai_tools(agent, a):
    m = agent.modules.mods.get("ai")
    if not (m and m.running):
        return "AI Defence is off"
    s = m.status()
    return {"permissions": s.get("perms"), "risky_items": [
        {"id": i["id"], "name": i["name"], "path": i["path"], "risk": i["risk"], "findings": [f["msg"] for f in i["findings"]][:6]}
        for i in s.get("items", []) if i["risk"] in ("medium", "high") and not i.get("trusted")][:40]}


_S, _N = {"type": "string"}, {"type": "number"}
TOOLS = {
    "protection_status": (protection_status, "nAV's own health: modules, driver, signatures, recent scans, quarantine.", {}),
    "events": (events, "nAV security events, newest first.", {"hours": _N, "contains": _S, "limit": _N}),
    "file_info": (file_info, "Everything nAV knows about one file: hash, verified signer, origin, NSRL and VirusTotal reputation, history.",
                  {"path": _S}),
    "scan_file": (scan_file, "Scan one file with nAV's engine (signatures, YARA, heuristics).", {"path": _S}),
    "processes": (processes, "Running programs grouped by executable. 'contains' filters and shows more command lines.",
                  {"contains": _S}),
    "connections": (connections, "Programs with open connections to the internet.", {}),
    "persistence": (persistence, "What starts by itself: registry, startup folders, services, non-Microsoft tasks.", {}),
    "recent_changes": (recent_changes, "Tasks, services, drivers, startup items, administrators, firewall rules and WMI "
                       "subscriptions that were added or changed, and older ones that look risky.", {"hours": _N}),
    "recent_programs": (recent_programs, "Executables and scripts that recently appeared in user folders.", {"hours": _N}),
    "network_exposure": (network_exposure, "Ports reachable from the network and the firewall state.", {}),
    "windows_security": (windows_security, "Windows security settings: firewall, Windows Update, UAC, Secure Boot, test signing, "
                         "memory integrity, BitLocker, SmartScreen, Defender, standard user, macros, PowerShell, USB, allowlisting, restore "
                         "points; and how well the PC aligns with the Baseline / Hardened / Strict profiles (tier = the first "
                         "profile that asks for a check). 'accepted' = the user decided to live with it.", {}),
    "vulnerable_software": (vulnerable_software, "Installed software with known CVEs or pending updates.", {}),
    "blocked_domains": (blocked_domains, "Dangerous domains nAV blocked.", {}),
    "ai_tools": (ai_tools, "Risky permissions, skills and MCP servers of the AI tools on this PC.", {}),
}


def describe():
    return [{"name": n, "description": d, "annotations": {"readOnlyHint": True},
             "inputSchema": {"type": "object", "properties": props, "required": ["path"] if "path" in props else []}}
            for n, (_, d, props) in TOOLS.items()]


def call(agent, name, args):
    if name not in TOOLS:
        raise ValueError("unknown tool")
    s = json.dumps(TOOLS[name][0](agent, args if isinstance(args, dict) else {}), default=str, ensure_ascii=False)
    return s if len(s) <= MAX_REPLY else s[:MAX_REPLY] + " ...[cut, %d characters in total - narrow it down]" % len(s)
