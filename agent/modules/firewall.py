r"""Firewall - control and monitor the built-in Windows Defender Firewall.

* State: the three profiles (Domain / Private / Public): on/off, default inbound/outbound action.
* Networks: which network you are on and whether Windows treats it as Public or Private.
* Network safety: a checklist (firewall on, inbound blocked, risky services exposed, open Wi-Fi,
  file sharing on public networks, dropped-packet logging...) with one-click fixes.
* Rules: every inbound/outbound rule (read straight from the registry - fast), enable/disable,
  delete your own rules, add rules, block a program.
* Logs: the Windows firewall log (pfirewall.log) - dropped and allowed connections.
* Guard: turns the firewall back on if something switches it off, and alerts when a program
  adds a new rule that lets the internet in.
nAV never turns the Windows Firewall off: switching this module off only stops the guard.
"""
import collections
import ctypes
import json
import logging
import os
import re
import threading
import time
import winreg

from modules import Module, module_dir, ps, ps_json, psq, run

log = logging.getLogger("firewall")
RULES_KEY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
GPO_KEY = r"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules"
PROTO = {"1": "ICMPv4", "6": "TCP", "17": "UDP", "58": "ICMPv6", "2": "IGMP", "47": "GRE", "41": "IPv6"}
PROTO_IN = {"TCP": "TCP", "UDP": "UDP", "ANY": "Any", "ICMPV4": "ICMPv4", "ICMPV6": "ICMPv6"}
PROFILES = ("Domain", "Private", "Public")
RISKY_PORTS = {21: "FTP", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB file sharing",
               3389: "Remote Desktop", 5900: "VNC", 5985: "WinRM", 5986: "WinRM", 22: "SSH",
               1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"}
RISKY_GROUPS = {"@FirewallAPI.dll,-28502": "File and Printer Sharing", "@FirewallAPI.dll,-32752": "Network Discovery",
                "@FirewallAPI.dll,-28752": "Remote Desktop", "@FirewallAPI.dll,-33002": "Remote Assistance",
                "@FirewallAPI.dll,-30267": "Windows Remote Management"}
OWN = "nAV-"
NAME_OK = re.compile(r"^[\w {}\-.:@,()#\[\]|/\\]{1,200}$")
PORT_OK = re.compile(r"^(Any|\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*)$")
ADDR_OK = re.compile(r"^(Any|LocalSubnet|Internet|Intranet|DNS|DHCP|DefaultGateway|[0-9A-Fa-f:.,/\-]{1,500})$")


q = psq


_ind_cache = {}


def indirect(s):
    """Resolve '@FirewallAPI.dll,-28502' style resource strings to text."""
    if not s or not s.startswith("@"):
        return s or ""
    if s in _ind_cache:
        return _ind_cache[s]
    out = s
    try:
        buf = ctypes.create_unicode_buffer(1024)
        if ctypes.windll.shlwapi.SHLoadIndirectString(s, buf, 1024, None) == 0:
            out = buf.value
    except Exception:
        pass
    _ind_cache[s] = out
    return out


def parse_rule(rid, val, store="local"):
    f = collections.defaultdict(list)
    for part in str(val).split("|")[1:]:
        k, _, v = part.partition("=")
        if k:
            f[k].append(v)
    g = lambda k, d="": (f.get(k) or [d])[0]
    app = os.path.expandvars(g("App")) if g("App") else ""
    group = g("EmbedCtxt")
    prof = f.get("Profile") or ["Any"]
    special = [v for k, vs in f.items() if k.startswith("LPort2") for v in vs]
    name = indirect(g("Name")) or rid
    return {"id": rid, "name": name, "desc": indirect(g("Desc"))[:300], "group": indirect(group), "group_raw": group,
            "dir": "in" if g("Dir") == "In" else "out", "action": g("Action").lower(),
            "enabled": g("Active").upper() == "TRUE", "protocol": PROTO.get(g("Protocol"), g("Protocol") or "Any"),
            "lport": ",".join(f.get("LPort", []) + special) or "Any",
            "restricted": any(k.startswith("TTK") for k in f), "rport": ",".join(f.get("RPort", [])) or "Any",
            "remote": ",".join(f.get("RA4", []) + f.get("RA6", [])) or "Any",
            "local": ",".join(f.get("LA4", []) + f.get("LA6", [])) or "Any",
            "profiles": "Any" if prof == ["Any"] or len(prof) >= 3 else ",".join(prof),
            "app": app, "svc": g("Svc"), "pkg": bool(g("PFN") or g("LUAuth")), "store": store,
            "own": rid.startswith(OWN)}


def read_rules():
    out = []
    for key, store in ((RULES_KEY, "local"), (GPO_KEY, "policy")):
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        except OSError:
            continue
        with k:
            i = 0
            while True:
                try:
                    n, v, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                try:
                    out.append(parse_rule(n, v, store))
                except Exception:
                    pass
    return out


PROFILE_PS = (
    "$p = @(Get-NetFirewallProfile -PolicyStore ActiveStore | % { [pscustomobject]@{name=$_.Name; "
    "enabled=[string]$_.Enabled; inbound=[string]$_.DefaultInboundAction; outbound=[string]$_.DefaultOutboundAction; "
    "allow_rules=[string]$_.AllowInboundRules; log_allowed=[string]$_.LogAllowed; log_blocked=[string]$_.LogBlocked; "
    "log_file=[string]$_.LogFileName; log_kb=[int]$_.LogMaxSizeKilobytes; notify=[string]$_.NotifyOnListen} }); "
    "$n = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | % { [pscustomobject]@{name=$_.Name; "
    "alias=$_.InterfaceAlias; index=[int]$_.InterfaceIndex; category=[string]$_.NetworkCategory; "
    "v4=[string]$_.IPv4Connectivity; v6=[string]$_.IPv6Connectivity} }); "
    "[pscustomobject]@{profiles=$p; networks=$n}")


def fw_state():
    out = ps(PROFILE_PS + " | ConvertTo-Json -Depth 4 -Compress", timeout=60).strip()
    d = json.loads(out) if out else {}
    profs = d.get("profiles") or []
    nets = d.get("networks") or []
    profs = profs if isinstance(profs, list) else [profs]
    nets = nets if isinstance(nets, list) else [nets]
    for p in profs:
        p["on"] = p.get("enabled") != "False"
        p["inbound"] = "Block" if p.get("inbound") in ("NotConfigured", "", None) else p["inbound"]
        p["outbound"] = "Allow" if p.get("outbound") in ("NotConfigured", "", None) else p["outbound"]
        p["shields"] = p.get("allow_rules") == "False"
        p["log_file"] = os.path.expandvars((p.get("log_file") or "").replace("%systemroot%", "%SystemRoot%"))
    for n in nets:
        n["profile"] = "Domain" if n.get("category", "").startswith("Domain") else n.get("category", "Public")
    return {"profiles": profs, "networks": nets, "t": time.time()}


def wifi_state():
    try:
        r = run(["netsh", "wlan", "show", "interfaces"], timeout=15)
    except Exception:
        return []
    if r.returncode != 0:
        return []
    out, cur = [], None
    for line in (r.stdout or "").splitlines():
        k, sep, v = line.partition(" : ")
        if not sep:
            continue
        k, v = k.strip().lower(), v.strip()
        if k == "name":
            cur = {"name": v}
            out.append(cur)
        elif cur is not None and k in ("ssid", "authentication", "cipher", "state", "signal"):
            cur[k] = v
    return [w for w in out if w.get("state", "").lower() == "connected"]


def listening():
    """Sockets reachable from the network (not bound to loopback), with the owning program."""
    import psutil
    out, seen = [], set()
    names = {}
    for c in psutil.net_connections(kind="inet"):
        if not c.laddr:
            continue
        tcp = c.type == 1
        if tcp and c.status != "LISTEN":
            continue
        if not tcp and c.raddr:
            continue
        ip, port = c.laddr.ip, c.laddr.port
        if ip.startswith("127.") or ip == "::1":
            continue
        key = ("TCP" if tcp else "UDP", port, c.pid)
        if key in seen:
            continue
        seen.add(key)
        if c.pid not in names:
            try:
                p = psutil.Process(c.pid)
                names[c.pid] = (p.name(), p.exe())
            except Exception:
                names[c.pid] = ("System" if c.pid in (0, 4) else "pid %s" % c.pid, "")
        n, exe = names[c.pid]
        out.append({"proto": key[0], "port": port, "ip": ip, "pid": c.pid, "process": n, "path": exe,
                    "risky": RISKY_PORTS.get(port, "") if tcp else ""})
    out.sort(key=lambda x: (not x["risky"], x["proto"], x["port"]))
    return out


def _in_ports(spec, port):
    if spec == "Any":
        return True
    for part in spec.split(","):
        a, _, b = part.partition("-")
        if a.isdigit() and (int(a) == port if not b else b.isdigit() and int(a) <= port <= int(b)):
            return True
    return False


_svc_cache = {"t": 0, "map": {}}


def service_pids():
    """pid -> set of service names (tasklist /svc is ~50x faster than enumerating services)."""
    if time.time() - _svc_cache["t"] < 120:
        return _svc_cache["map"]
    m = collections.defaultdict(set)
    try:
        import csv
        r = run(["tasklist", "/svc", "/fo", "csv", "/nh"], timeout=30)
        for row in csv.reader((r.stdout or "").splitlines()):
            if len(row) >= 3 and row[1].isdigit() and row[2] != "N/A":
                m[int(row[1])].update(s.strip().lower() for s in row[2].split(","))
    except Exception:
        log.exception("tasklist")
    _svc_cache.update(t=time.time(), map=m)
    return m


def annotate(items, rules, active, profs):
    """For each listening socket: which enabled inbound-allow rules let it in on the active networks."""
    svcs = service_pids()
    allow = [r for r in rules if r["enabled"] and r["dir"] == "in" and r["action"] == "allow" and not r.get("restricted")
             and r["protocol"] in ("TCP", "UDP", "Any")]
    for x in items:
        x["open"], x["open_on"] = [], []
        exe = (x.get("path") or "").lower()
        for r in allow:
            on = [a for a in active if (r["profiles"] == "Any" or a in r["profiles"]) and not profs.get(a, {}).get("shields")]
            if not on or r["protocol"] not in ("Any", x["proto"]):
                continue
            app = (r["app"] or "").lower()
            if app and app != "system" and app != exe:
                continue
            if app == "system" and x["pid"] != 4:
                continue
            if r["svc"] and r["svc"] != "*" and r["svc"].lower() not in svcs.get(x["pid"], set()):
                continue
            if r["lport"] == "Any" and not app:
                continue          # port-less, program-less rules (ICMP etc.)
            if r["lport"] != "Any" and not re.fullmatch(r"[\d,\-]+", r["lport"]):
                continue          # RPC / IPHTTPS / Teredo keywords
            if _in_ports(r["lport"], x["port"]):
                x["open"].append(r["name"] + ("" if r["remote"] == "Any" else " (" + ",".join(dict.fromkeys(r["remote"].split(","))) + " only)"))
                x["open_on"] += on
        x["open"] = sorted(set(x["open"]))[:5]
        x["open_on"] = sorted(set(x["open_on"]))
    return items


LOG_FIELDS = ["date", "time", "action", "protocol", "src", "dst", "sport", "dport", "size", "tcpflags", "tcpsyn",
              "tcpack", "tcpwin", "icmptype", "icmpcode", "info", "path", "pid"]


def read_log(path, max_bytes=3 << 20):
    rows = []
    for p in (path + ".old", path):
        try:
            with open(p, "rb") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - max_bytes))
                data = f.read().decode("utf-8", "replace")
        except FileNotFoundError:
            continue
        except OSError as e:
            if p == path:
                raise RuntimeError("cannot read the firewall log: %s" % e)
            continue
        fields = LOG_FIELDS
        for line in data.splitlines():
            if line.startswith("#Fields:"):
                fields = line[8:].split()
                continue
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 8:
                continue
            r = dict(zip([x.replace("src-ip", "src").replace("dst-ip", "dst").replace("src-port", "sport")
                          .replace("dst-port", "dport") for x in fields], parts))
            rows.append({"t": r.get("date", "") + " " + r.get("time", ""), "action": r.get("action", ""),
                         "proto": r.get("protocol", ""), "src": r.get("src", ""), "dst": r.get("dst", ""),
                         "sport": r.get("sport", ""), "dport": r.get("dport", ""),
                         "dir": {"SEND": "out", "RECEIVE": "in"}.get(r.get("path", ""), r.get("path", "").lower()),
                         "pid": r.get("pid", "-")})
    return rows


class Firewall(Module):
    id = "firewall"
    name = "Firewall"
    summary = ("Controls and watches the built-in Windows Firewall: state of each network profile, inbound and "
               "outbound rules, a network-safety checklist with one-click fixes, the firewall log, and a guard "
               "that switches the firewall back on and warns you when a program opens your PC to the internet.")
    needs_admin = True
    notify_category = "protection"
    software = [{"name": "Windows Defender Firewall", "about": "Built into Windows - nAV controls it, nothing is installed."}]

    def __init__(self, agent):
        super().__init__(agent)
        self.dir = module_dir("firewall")
        self.stop_ev = threading.Event()
        self._wake = threading.Event()
        self.st = {}
        self.safety = []
        self.known = None                      # rule ids seen last time (for new-rule alerts)
        self.guard_stats = {"reenabled": 0, "new_rules": 0, "last": 0}
        self.slock = threading.Lock()
        self._pidmap = {}

    # ---- state
    def refresh(self):
        with self.slock:
            st = fw_state()
            st["wifi"] = wifi_state()
            self.st = st
            try:
                self.safety = self._safety(st)
            except Exception:
                log.exception("safety checks")
            return st

    def state(self, max_age=20):
        if not self.st or time.time() - self.st.get("t", 0) > max_age:
            self.refresh()
        return self.st

    def _active_profiles(self, st):
        return {n["profile"] for n in st.get("networks", [])} or {"Public"}

    def _safety(self, st):
        c = []
        add = lambda cid, level, title, detail="", fix="": c.append(
            {"id": cid, "level": level, "title": title, "detail": detail, "fix": fix})
        profs = {p["name"]: p for p in st.get("profiles", [])}
        off = [n for n, p in profs.items() if not p["on"]]
        add("fw_on", "bad" if off else "good",
            "Firewall is OFF for: " + ", ".join(off) if off else "Firewall is on for all network types",
            "With the firewall off, any program listening on the network can be reached." if off else "", "fw_on" if off else "")
        allow_in = [n for n, p in profs.items() if p["inbound"] == "Allow"]
        add("inbound", "bad" if allow_in else "good",
            "Incoming connections are ALLOWED by default on: " + ", ".join(allow_in) if allow_in
            else "Unsolicited incoming connections are blocked", "" , "inbound" if allow_in else "")
        active = self._active_profiles(st)
        nets = st.get("networks", [])
        priv = [n for n in nets if n["profile"] == "Private" and "tailscale" not in (n.get("alias") or "").lower()]
        if priv:
            add("netcat", "info", "Connected network treated as Private (trusted): " + ", ".join(n["name"] for n in priv),
                "Fine for your home network. On a café/hotel/airport network switch it to Public.", "")
        elif nets:
            add("netcat", "good", "Connected network uses the Public (strict) profile",
                ", ".join(n["name"] for n in nets if n["profile"] == "Public"))
        for w in st.get("wifi", []):
            auth = (w.get("authentication") or "").lower()
            if auth.startswith("open") or "wep" in (w.get("cipher") or "").lower():
                add("wifi", "bad", "Wi-Fi '%s' is not encrypted (%s)" % (w.get("ssid"), w.get("authentication")),
                    "Anyone nearby can see your traffic. Use a VPN on this network.", "")
            else:
                add("wifi", "good", "Wi-Fi '%s' is encrypted (%s)" % (w.get("ssid"), w.get("authentication")))
        rules = read_rules()
        exposed = collections.defaultdict(list)
        for r in rules:
            if r["enabled"] and r["dir"] == "in" and r["action"] == "allow" and r["group_raw"] in RISKY_GROUPS and \
                    (r["profiles"] == "Any" or "Public" in r["profiles"]):
                exposed[RISKY_GROUPS[r["group_raw"]]].append(r["id"])
        for g, ids in exposed.items():
            add("grp:" + g, "warn", "%s is open on Public networks" % g,
                "%d inbound rule(s) allow it on networks you don't trust." % len(ids), "grp:" + g)
        if not exposed:
            add("grp", "good", "File sharing, Network Discovery and Remote Desktop are closed on Public networks")
        try:
            lis = annotate(listening(), rules, active, profs)
        except Exception:
            log.exception("listening")
            lis = []
        risky_open = [x for x in lis if x["risky"] and x["open"]]
        risky_closed = [x for x in lis if x["risky"] and not x["open"]]
        netname = lambda p: ", ".join(n["name"] for n in st.get("networks", []) if n["profile"] == p) or p
        if risky_open:
            pub = [x for x in risky_open if "Public" in x["open_on"]]
            add("ports", "bad" if pub else "warn",
                "Reachable from the network: " + ", ".join(sorted({"%s (%d) on %s" % (x["risky"], x["port"], "/".join(netname(p) for p in x["open_on"])) for x in risky_open})),
                "Allowed by: " + "; ".join(sorted({r for x in risky_open for r in x["open"]}))[:400] +
                ". Fine if you use them; otherwise block them under Exposure.", "")
        elif risky_closed:
            add("ports", "good", "Risky services are listening but the firewall blocks them: " +
                ", ".join(sorted({"%s (%d)" % (x["risky"], x["port"]) for x in risky_closed})))
        else:
            add("ports", "good", "No risky services (RDP, SMB, VNC, databases...) are listening on the network")
        shields = [n for n in active if profs.get(n, {}).get("shields")]
        if shields:
            add("shields", "good", "Shields up: all incoming connections blocked on " + ", ".join(shields))
        logoff = [n for n in active if profs.get(n) and profs[n].get("log_blocked") != "True"]
        add("log", "warn" if logoff else "good",
            "Blocked connections are not logged" if logoff else "Blocked connections are logged",
            "Turn on logging to see who tried to connect." if logoff else "", "log" if logoff else "")
        web = self.agent.modules.mods.get("web")
        add("dns", "good" if web and web.running else "info",
            "Web Protection filters DNS (malicious sites blocked)" if web and web.running
            else "Web Protection is off - malicious domains are not blocked")
        return c

    def score(self):
        w = {"good": 0, "info": 0, "warn": 10, "bad": 30}
        return max(0, 100 - sum(w.get(x["level"], 0) for x in self.safety))

    # ---- guard loop
    def _guard_once(self):
        cfg = self.cfg()
        st = self.refresh()
        if cfg.get("enforce", True):
            off = [p["name"] for p in st.get("profiles", []) if not p["on"]]
            if off:
                try:
                    ps("Set-NetFirewallProfile -Profile %s -Enabled True" % ",".join(off))
                    self.guard_stats["reenabled"] += 1
                    self.event("firewall", "critical", "Windows Firewall was turned off (%s) - nAV turned it back on"
                               % ", ".join(off), "", {}, notify=True)
                    self.refresh()
                except Exception as e:
                    self.event("firewall", "critical", "Windows Firewall is off (%s) and could not be turned back on: %s"
                               % (", ".join(off), e), "", {}, notify=True)
        if cfg.get("log_blocked", True) or cfg.get("log_allowed"):
            want_b, want_a = "True" if cfg.get("log_blocked", True) else "False", "True" if cfg.get("log_allowed") else "False"
            bad = [p["name"] for p in st.get("profiles", []) if p.get("log_blocked") != want_b or p.get("log_allowed") != want_a]
            if bad:
                try:
                    ps("Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked %s -LogAllowed %s -LogMaxSizeKilobytes %d"
                       % (want_b, want_a, int(cfg.get("log_kb", 16384))))
                except Exception:
                    log.exception("set logging")
        shields = bool(cfg.get("public_shields"))
        pub = next((p for p in st.get("profiles", []) if p["name"] == "Public"), None)
        if pub and pub["shields"] != shields:
            try:
                ps("Set-NetFirewallProfile -Profile Public -AllowInboundRules %s" % ("False" if shields else "NotConfigured"))
            except Exception:
                log.exception("shields")
        rules = read_rules()
        ids = {r["id"] for r in rules}
        if self.known is not None and cfg.get("alert_new_rules", True):
            for r in rules:
                if r["id"] in self.known or r["own"] or not r["enabled"]:
                    continue
                if r["dir"] == "in" and r["action"] == "allow":
                    self.guard_stats["new_rules"] += 1
                    what = r["app"] or r["svc"] or ("port " + r["lport"])
                    self.event("firewall", "warning", "New firewall rule lets the network in: " + r["name"],
                               what, {"rule": r["id"], "ports": r["lport"], "profiles": r["profiles"]}, notify=True)
        self.known = ids
        self.guard_stats["last"] = time.time()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                self._guard_once()
                self.error = ""
            except Exception as e:
                log.exception("firewall guard")
                self.error = str(e)
            self._wake.wait(max(15, int(self.cfg().get("check_seconds", 60))))
            self._wake.clear()

    def start(self):
        self.stop_ev.clear()
        self.known = None
        threading.Thread(target=self._loop, daemon=True, name="firewall").start()

    def stop(self):
        self.stop_ev.set()
        self._wake.set()
        try:                                   # don't leave "shields up" behind
            if self.st and any(p["name"] == "Public" and p["shields"] for p in self.st.get("profiles", [])):
                ps("Set-NetFirewallProfile -Profile Public -AllowInboundRules NotConfigured")
        except Exception:
            log.exception("shields off")

    def recover(self):
        pass

    def on_settings(self):
        self._wake.set()

    def status(self):
        st = self.st or {}
        profs = st.get("profiles", [])
        return {"profiles": profs, "networks": st.get("networks", []), "wifi": st.get("wifi", []),
                "active": sorted(self._active_profiles(st)) if st else [],
                "all_on": bool(profs) and all(p["on"] for p in profs), "safety": self.safety, "score": self.score(),
                "guard": self.guard_stats, "t": st.get("t", 0)}

    # ---- actions
    def _rule(self, rid):
        r = next((x for x in read_rules() if x["id"] == rid), None)
        if not r:
            raise ValueError("rule not found")
        return r

    def _after_change(self, title, detail=""):
        self.event("firewall", "info", title, detail, {})
        self.known = {r["id"] for r in read_rules()}
        threading.Thread(target=self.refresh, daemon=True).start()

    def _fix(self, cid):
        if cid == "fw_on":
            ps("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True")
        elif cid == "inbound":
            ps("Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block")
        elif cid == "log":
            self.save_cfg({"log_blocked": True})
            ps("Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogMaxSizeKilobytes %d"
               % int(self.cfg().get("log_kb", 16384)))
        elif cid.startswith("grp:"):
            g = cid[4:]
            raw = next((k for k, v in RISKY_GROUPS.items() if v == g), None)
            if not raw:
                raise ValueError("unknown group")
            ids = [r["id"] for r in read_rules() if r["group_raw"] == raw and r["dir"] == "in" and r["enabled"]
                   and r["action"] == "allow" and (r["profiles"] == "Any" or "Public" in r["profiles"]) and r["store"] == "local"]
            if ids:
                ps("Get-NetFirewallRule -Name %s | Disable-NetFirewallRule" % ",".join(q(i) for i in ids), timeout=120)
        else:
            raise ValueError("no automatic fix for " + cid)
        self._after_change("Firewall fix applied: " + cid)

    def action(self, name, args):
        args = args or {}
        if name == "state":
            self.refresh()
            return self.status()
        if name == "rules":
            rules = read_rules()
            return {"rules": rules, "count": len(rules)}
        if name == "exposure":
            st = self.state(60)
            profs = {p["name"]: p for p in st.get("profiles", [])}
            return {"listening": annotate(listening(), read_rules(), self._active_profiles(st), profs)}
        if name == "log":
            return self._log(args)
        if name == "fix":
            self._fix(str(args.get("id", "")))
            return {"ok": True}
        if name == "fix_all":
            done = []
            for c in list(self.safety):
                if c.get("fix") and c["level"] in ("bad", "warn"):
                    try:
                        self._fix(c["fix"])
                        done.append(c["fix"])
                    except Exception as e:
                        log.warning("fix %s: %s", c["fix"], e)
            return {"ok": True, "fixed": done}
        if name == "profile":
            profs = [p for p in (args.get("profile") or "").split(",") if p in PROFILES]
            if not profs:
                raise ValueError("bad profile")
            parts = []
            if "enabled" in args:
                if not args["enabled"] and self.cfg().get("enforce", True):
                    return {"ok": False, "error": "The firewall guard is on - turn off 'Keep the firewall on' in Firewall settings first."}
                parts.append("-Enabled " + ("True" if args["enabled"] else "False"))
            for k, flag in (("inbound", "-DefaultInboundAction"), ("outbound", "-DefaultOutboundAction")):
                if k in args:
                    if args[k] not in ("Block", "Allow"):
                        raise ValueError("bad action")
                    parts.append("%s %s" % (flag, args[k]))
            if not parts:
                raise ValueError("nothing to change")
            ps("Set-NetFirewallProfile -Profile %s %s" % (",".join(profs), " ".join(parts)))
            self._after_change("Firewall %s profile changed" % "/".join(profs), " ".join(parts))
            return {"ok": True}
        if name == "network":
            idx = int(args.get("index"))
            cat = args.get("category")
            if cat not in ("Public", "Private"):
                raise ValueError("bad category")
            ps("Set-NetConnectionProfile -InterfaceIndex %d -NetworkCategory %s" % (idx, cat))
            self._after_change("Network switched to %s" % cat)
            return {"ok": True}
        if name in ("rule_enable", "rule_disable"):
            r = self._rule(args.get("id", ""))
            if r["store"] != "local":
                raise ValueError("this rule is set by group policy")
            ps("Get-NetFirewallRule -Name %s | %s-NetFirewallRule" % (q(r["id"]), "Enable" if name == "rule_enable" else "Disable"))
            self._after_change("Firewall rule %s: %s" % ("enabled" if name == "rule_enable" else "disabled", r["name"]))
            return {"ok": True}
        if name == "rule_delete":
            r = self._rule(args.get("id", ""))
            if r["store"] != "local":
                raise ValueError("this rule is set by group policy")
            if r["group_raw"] and not r["own"]:
                raise ValueError("built-in Windows rule - disable it instead of deleting")
            ps("Remove-NetFirewallRule -Name %s" % q(r["id"]))
            self._after_change("Firewall rule deleted: " + r["name"])
            return {"ok": True}
        if name == "rule_add":
            return self._add_rule(args)
        if name == "block_app":
            path = (args.get("path") or "").strip().strip('"')
            if not os.path.isfile(path):
                raise ValueError("program not found: " + path)
            dirs = {"in": ["Inbound"], "out": ["Outbound"]}.get(args.get("dir"), ["Inbound", "Outbound"])
            base = os.path.basename(path)
            for d in dirs:
                self._add_rule({"name": "Block %s (%s)" % (base, d.lower()), "dir": d, "action": "Block", "program": path})
            return {"ok": True}
        return super().action(name, args)

    def _add_rule(self, a):
        name = (a.get("name") or "").strip()
        if not NAME_OK.match(name):
            raise ValueError("invalid rule name")
        d = {"in": "Inbound", "out": "Outbound"}.get(str(a.get("dir", "")).lower(), a.get("dir"))
        act = str(a.get("action", "Block")).capitalize()
        if d not in ("Inbound", "Outbound") or act not in ("Allow", "Block"):
            raise ValueError("bad direction/action")
        rid = OWN + time.strftime("%Y%m%d%H%M%S") + "-%04d" % (int(time.time() * 1000) % 10000)
        cmd = ["New-NetFirewallRule -Name %s -DisplayName %s -Group 'nAV' -Direction %s -Action %s"
               % (q(rid), q(name), d, act)]
        prog = (a.get("program") or "").strip().strip('"')
        if prog:
            if not os.path.isfile(os.path.expandvars(prog)):
                raise ValueError("program not found: " + prog)
            cmd.append("-Program " + q(prog))
        proto = PROTO_IN.get(str(a.get("protocol") or "Any").upper())
        if not proto:
            raise ValueError("bad protocol")
        cmd.append("-Protocol " + proto)
        for k, flag in (("lport", "-LocalPort"), ("rport", "-RemotePort")):
            v = str(a.get(k) or "Any").replace(" ", "")
            if v != "Any":
                if proto not in ("TCP", "UDP") or not PORT_OK.match(v):
                    raise ValueError("ports need TCP or UDP and look like 80,443 or 1000-2000")
                cmd.append("%s %s" % (flag, ",".join(q(x) for x in v.split(","))))
        ra = str(a.get("remote") or "Any").replace(" ", "")
        if ra != "Any":
            if not ADDR_OK.match(ra):
                raise ValueError("bad remote address")
            cmd.append("-RemoteAddress " + ",".join(q(x) for x in ra.split(",")))
        prof = [p for p in str(a.get("profiles") or "Any").split(",") if p in PROFILES]
        cmd.append("-Profile " + (",".join(prof) if prof else "Any"))
        ps(" ".join(cmd) + " | Out-Null")
        self._after_change("Firewall rule added: " + name, prog)
        return {"ok": True, "id": rid}

    def _log(self, a):
        st = self.state(60)
        files = {p.get("log_file") for p in st.get("profiles", []) if p.get("log_file")}
        path = next(iter(files), os.path.expandvars(r"%SystemRoot%\system32\LogFiles\Firewall\pfirewall.log"))
        logging_on = any(p.get("log_blocked") == "True" or p.get("log_allowed") == "True" for p in st.get("profiles", []))
        err = ""
        try:
            rows = read_log(path)
        except Exception as e:
            rows, err = [], str(e)
        if not rows and logging_on and not os.path.exists(path):
            err = err or "no log yet - Windows writes it as connections are blocked"
        flt, qq = a.get("filter", "all"), (a.get("q") or "").lower()
        if flt in ("DROP", "ALLOW"):
            rows = [r for r in rows if r["action"] == flt]
        if flt in ("in", "out"):
            rows = [r for r in rows if r["dir"] == flt]
        # map pid -> process name (best effort, live processes only)
        try:
            import psutil
            for r in rows[-3000:]:
                pid = r.get("pid")
                if pid and pid.isdigit() and pid not in self._pidmap:
                    try:
                        self._pidmap[pid] = psutil.Process(int(pid)).name()
                    except Exception:
                        self._pidmap[pid] = ""
                r["proc"] = self._pidmap.get(pid, "") if pid else ""
        except Exception:
            pass
        if qq:
            rows = [r for r in rows if qq in (" ".join(str(v) for v in r.values())).lower()]
        drops = [r for r in rows if r["action"] == "DROP" and r["dir"] == "in"]
        top_src = collections.Counter(r["src"] for r in drops).most_common(8)
        top_port = collections.Counter(r["dport"] for r in drops).most_common(8)
        counts = collections.Counter(r["action"] for r in rows)
        lim = max(10, min(2000, int(a.get("limit", 300))))
        return {"rows": rows[-lim:][::-1], "total": len(rows), "counts": counts, "top_src": top_src,
                "top_port": top_port, "file": path, "logging": logging_on, "error": err}
