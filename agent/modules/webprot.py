r"""Web Protection - a local filtering DNS resolver.

Windows (and every browser/app) is pointed at 127.0.0.1. Each lookup is checked against
malware / phishing / scam domain feeds; blocked names get 0.0.0.0, everything else is
forwarded to Quad9 (which also blocks malware domains) over encrypted DNS-over-TLS.
Quad9 is kept as the secondary DNS server, so name resolution keeps working (still
malware-filtered) even if the agent is not running.
"""
import array
import bisect
import collections
import concurrent.futures
import csv
import hashlib
import io
import ipaddress
import json
import logging
import os
import queue
import socket
import ssl
import struct
import threading
import time
import winreg
import zipfile

import config
from modules import Module, download, module_dir, ps, ps_json

log = logging.getLogger("web")

UPSTREAMS = {
    "quad9": {"ips": ["9.9.9.9", "149.112.112.112"], "host": "dns.quad9.net",
              "v6": "2620:fe::fe", "label": "Quad9 (blocks malware, Switzerland)"},
    "cloudflare": {"ips": ["1.1.1.2", "1.0.0.2"], "host": "security.cloudflare-dns.com",
                   "v6": "2606:4700:4700::1112", "label": "Cloudflare for Families - malware blocking"},
}
FEEDS = {
    "hagezi_tif": {"label": "HaGeZi Threat Intelligence (malware, phishing, scam)",
                   "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt"},
    "phishing_army": {"label": "Phishing Army",
                      "url": "https://phishing.army/download/phishing_army_blocklist.txt"},
    "urlhaus": {"label": "abuse.ch URLhaus (malware download sites)", "key": True,
                "url": "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"},
    "threatfox": {"label": "abuse.ch ThreatFox (C2 / malware IOCs)", "key": True,
                  "url": "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv"},
    "ads": {"label": "Ads & trackers (HaGeZi Pro)", "optional": True,
            "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"},
}
FEED_ORDER = list(FEEDS)
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
          64: "SVCB", 65: "HTTPS", 255: "ANY"}
BROWSER_POLICIES = [
    (r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode", winreg.REG_SZ, "off"),
    (r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode", winreg.REG_SZ, "off"),
    (r"SOFTWARE\Policies\BraveSoftware\Brave", "DnsOverHttpsMode", winreg.REG_SZ, "off"),
    (r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled", winreg.REG_DWORD, 0),
    (r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked", winreg.REG_DWORD, 1),
]


def h64(name):
    return int.from_bytes(hashlib.blake2b(name.encode(), digest_size=8).digest(), "little")


def norm_domain(s):
    s = s.strip().lower()
    if not s or s[0] in "#!;[":
        return None
    if s.startswith("||"):
        s = s[2:].split("^")[0]
    parts = s.split()
    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
        s = parts[1]
    elif len(parts) > 1:
        return None
    s = s.lstrip("*.").rstrip(".")
    if not s or "." not in s or "/" in s or len(s) > 253:
        return None
    try:
        ipaddress.ip_address(s)
        return None           # IP addresses can't be blocked by DNS
    except ValueError:
        pass
    return s


class DomainSet:
    """Compact blocklist: sorted 64-bit hashes + the feed index of each entry."""

    def __init__(self, hashes=None, feeds=None):
        self.h = hashes or array.array("Q")
        self.f = feeds or array.array("B")

    @classmethod
    def build(cls, per_feed):
        pairs = {}
        for idx, names in per_feed:
            for n in names:
                pairs.setdefault(h64(n), idx)
        keys = sorted(pairs)
        return cls(array.array("Q", keys), array.array("B", (pairs[k] for k in keys)))

    def __len__(self):
        return len(self.h)

    def _find(self, hv):
        i = bisect.bisect_left(self.h, hv)
        if i < len(self.h) and self.h[i] == hv:
            return self.f[i]
        return None

    def match(self, name):
        """Returns (matched_domain, feed_index) for name or any parent domain."""
        labels = name.split(".")
        for i in range(len(labels) - 1):
            d = ".".join(labels[i:])
            fi = self._find(h64(d))
            if fi is not None:
                return d, fi
        return None

    def save(self, path):
        with open(path, "wb") as f:
            f.write(struct.pack("<I", len(self.h)))
            self.h.tofile(f)
            self.f.tofile(f)

    @classmethod
    def load(cls, path):
        with open(path, "rb") as f:
            n = struct.unpack("<I", f.read(4))[0]
            h = array.array("Q")
            h.fromfile(f, n)
            fe = array.array("B")
            fe.fromfile(f, n)
        return cls(h, fe)


# ---------------------------------------------------------------- DNS wire helpers
def parse_question(q):
    """-> (qname, qtype, end_offset) or None"""
    if len(q) < 17:
        return None
    qd = struct.unpack(">H", q[4:6])[0]
    if qd != 1:
        return None
    i, labels = 12, []
    while True:
        if i >= len(q):
            return None
        n = q[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:
            return None
        labels.append(q[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    if i + 4 > len(q):
        return None
    qtype = struct.unpack(">H", q[i:i + 2])[0]
    return ".".join(labels).lower(), qtype, i + 4


def block_reply(q, qtype, qend):
    flags = 0x8180 | (struct.unpack(">H", q[2:4])[0] & 0x0100)
    if qtype == 1:
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + b"\x00" * 4
    elif qtype == 28:
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 60, 16) + b"\x00" * 16
    else:
        ans = b""
    hdr = q[:2] + struct.pack(">HHHHH", flags, 1, 1 if ans else 0, 0, 0)
    return hdr + q[12:qend] + ans


def servfail(q):
    return q[:2] + struct.pack(">HHHHH", 0x8182, 0, 0, 0, 0)


# ---------------------------------------------------------------- upstream (DNS-over-TLS)
class Upstream:
    def __init__(self, ips, host):
        self.ips, self.host = ips, host
        self.ctx = ssl.create_default_context()
        self.pool = queue.LifoQueue()
        self.failures = 0
        self.mode = "DNS-over-TLS"

    def _connect(self):
        last = None
        for ip in self.ips:
            try:
                s = socket.create_connection((ip, 853), timeout=3)
                return self.ctx.wrap_socket(s, server_hostname=self.host)
            except OSError as e:
                last = e
        raise last or OSError("no upstream")

    @staticmethod
    def _recv(s, n):
        b = b""
        while len(b) < n:
            c = s.recv(n - len(b))
            if not c:
                raise OSError("closed")
            b += c
        return b

    def _tls(self, q):
        for attempt in range(2):
            try:
                s = self.pool.get_nowait()
            except queue.Empty:
                s = self._connect()
            try:
                s.settimeout(3)
                s.sendall(struct.pack(">H", len(q)) + q)
                n = struct.unpack(">H", self._recv(s, 2))[0]
                r = self._recv(s, n)
                if self.pool.qsize() < 8:
                    self.pool.put(s)
                else:
                    s.close()
                return r
            except OSError:
                try:
                    s.close()
                except OSError:
                    pass
                if attempt:
                    raise

    def _udp(self, q):
        for ip in self.ips:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(2)
            try:
                u.sendto(q, (ip, 53))
                return u.recv(4096)
            except OSError:
                continue
            finally:
                u.close()
        raise OSError("upstream unreachable")

    def query(self, q):
        try:
            r = self._tls(q)
            self.failures = 0
            self.mode = "DNS-over-TLS"
            return r
        except OSError:
            self.failures += 1
            self.mode = "plain DNS (TLS unavailable)"
            return self._udp(q)

    def close(self):
        while True:
            try:
                self.pool.get_nowait().close()
            except Exception:
                break


# ---------------------------------------------------------------- the module
class WebProtection(Module):
    notify_category = "web"
    id = "web"
    name = "Web Protection"
    summary = ("Blocks malicious, phishing and scam websites for every browser and app, using a local "
               "filtering DNS resolver with ~900k known-bad domains (updated twice a day) and encrypted "
               "DNS to Quad9. Optional ad & tracker blocking.")
    needs_admin = True

    def __init__(self, agent):
        super().__init__(agent)
        self.dir = module_dir("web")
        self.blocklist = DomainSet()
        self.allow = set()
        self.extra_block = set()
        self.socks = []
        self.pool = None
        self.up = None
        self.stop_ev = threading.Event()
        self.stats = {"queries": 0, "blocked": 0, "errors": 0, "since": time.time()}
        self.recent = collections.deque(maxlen=200)
        self.top = collections.Counter()
        self.last_notify = {}
        self.feed_info = {}
        self.applied = []
        self.built_feeds = None          # feed ids the loaded blocklist was built from
        self.feeds_busy = ""
        self.qlog = collections.deque(maxlen=5000)       # DNS query log (memory, newest first)
        self.qlog_q = queue.Queue(20000)                   # -> daily JSONL files
        self.qlog_dir = self.dir / "dnslog"
        threading.Thread(target=self._qlog_writer, daemon=True, name="dns-log").start()

    # ---- feeds
    def feed_urls(self):
        c = self.cfg()
        key = config.load()["signatures"].get("malwarebazaar_auth_key", "").strip()
        out = []
        for i, fid in enumerate(FEED_ORDER):
            f = FEEDS[fid]
            if not c["feeds"].get(fid, not f.get("optional")):
                continue
            if f.get("key"):
                if not key:
                    continue
                out.append((i, fid, f["url"].format(key=key)))
            else:
                out.append((i, fid, f["url"]))
        return out

    def enabled_feeds(self):
        return tuple(fid for _, fid, _ in self.feed_urls())

    def update_feeds(self, force=False):
        self.feeds_busy = "updating block lists"
        try:
            return self._update_feeds(force)
        finally:
            self.feeds_busy = ""

    def _update_feeds(self, force=False):
        fdir = self.dir / "feeds"
        fdir.mkdir(exist_ok=True)
        per_feed, info = [], {}
        for idx, fid, url in self.feed_urls():
            path = fdir / (fid + ".txt")
            age = time.time() - path.stat().st_mtime if path.exists() else 1e9
            try:
                if force or age > 11 * 3600:
                    download(url, path, timeout=180)
                names = self._parse_feed(fid, path)
                per_feed.append((idx, names))
                info[fid] = {"domains": len(names), "updated": path.stat().st_mtime}
            except Exception as e:
                log.warning("feed %s: %s", fid, e)
                info[fid] = {"error": str(e)[:200]}
                if path.exists():
                    names = self._parse_feed(fid, path)
                    per_feed.append((idx, names))
                    info[fid].update(domains=len(names), updated=path.stat().st_mtime)
        ds = DomainSet.build(per_feed)
        ds.save(self.dir / "blocklist.bin")
        enabled = self.enabled_feeds()
        (self.dir / "feeds.json").write_text(json.dumps(dict(info, _enabled=list(enabled))))
        self.blocklist, self.feed_info, self.built_feeds = ds, info, enabled
        if self.running:
            self.event("web", "info", "Block lists updated - %s domains blocked" % format(len(ds), ","))
        log.info("web blocklist: %d domains", len(ds))
        return info

    @staticmethod
    def _parse_feed(fid, path):
        raw = path.read_bytes()
        if raw[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                raw = z.read(z.namelist()[0])
        text = raw.decode("utf-8", "replace")
        names = set()
        if fid in ("urlhaus", "threatfox"):
            from urllib.parse import urlsplit
            rows = csv.reader(line for line in text.splitlines() if line and not line.startswith("#"))
            for row in rows:
                for cell in row:
                    cell = cell.strip().strip('"')
                    if "://" in cell:
                        host = urlsplit(cell).hostname
                    elif cell.count(".") >= 1 and " " not in cell and len(cell) < 200 and ":" not in cell:
                        host = cell if any(ch.isalpha() for ch in cell.split(".")[-1]) else None
                    else:
                        host = None
                    d = norm_domain(host) if host else None
                    if d:
                        names.add(d)
        else:
            for line in text.splitlines():
                d = norm_domain(line)
                if d:
                    names.add(d)
        return names

    def _load_lists(self):
        c = self.cfg()
        self.allow = {d for d in (norm_domain(x) for x in c.get("allow_domains", [])) if d}
        self.extra_block = {d for d in (norm_domain(x) for x in c.get("block_domains", [])) if d}
        p = self.dir / "blocklist.bin"
        try:
            self.feed_info = json.loads((self.dir / "feeds.json").read_text())
        except Exception:
            self.feed_info = {}
        built = tuple(self.feed_info.pop("_enabled", ()) or ())
        same = set(built) == set(self.enabled_feeds())
        if p.exists() and same and time.time() - p.stat().st_mtime < 12 * 3600:
            self.blocklist = DomainSet.load(p)
            self.built_feeds = built
        elif p.exists() and self.running:
            # feed selection changed while running: keep filtering with the old list, rebuild in background
            threading.Thread(target=self._bg_update, daemon=True, name="web-feeds-now").start()
        else:
            try:
                self.update_feeds()
            except Exception:
                log.exception("feed update")
                if p.exists():
                    self.blocklist = DomainSet.load(p)

    def _bg_update(self):
        if self.feeds_busy:
            return
        try:
            self.update_feeds()
        except Exception:
            log.exception("feed update")

    def _feed_loop(self):
        while not self.stop_ev.wait(1800):
            p = self.dir / "blocklist.bin"
            if not p.exists() or time.time() - p.stat().st_mtime > 12 * 3600:
                try:
                    self.update_feeds()
                except Exception:
                    log.exception("feed update")
            try:
                self.apply_dns(quiet=True)      # pick up newly connected adapters
            except Exception:
                pass

    # ---- resolver
    def check(self, name):
        if not name:
            return None
        for d in self._suffixes(name):
            if d in self.allow:
                return None
        for d in self._suffixes(name):
            if d in self.extra_block:
                return d, "your block list"
        m = self.blocklist.match(name)
        if m:
            return m[0], FEEDS[FEED_ORDER[m[1]]]["label"] if m[1] < len(FEED_ORDER) else "feed"
        return None

    @staticmethod
    def _suffixes(name):
        labels = name.split(".")
        return [".".join(labels[i:]) for i in range(len(labels) - 1)]

    def resolve(self, q):
        self.stats["queries"] += 1
        t0 = time.time()
        pq = parse_question(q)
        name, qtype = (pq[0], pq[1]) if pq else ("", 0)
        if pq:
            hit = self.check(name)
            if hit:
                self._blocked(name, hit)
                self._log(t0, name, qtype, "blocked", hit[0], hit[1])
                return block_reply(q, qtype, pq[2])
        try:
            r = self.up.query(q)
            if pq:
                self._log(t0, name, qtype, "allowed", "", "", r)
            return r
        except OSError:
            self.stats["errors"] += 1
            if pq:
                self._log(t0, name, qtype, "error", "", "upstream unreachable")
            return servfail(q)

    # ---- DNS query log
    def _log(self, t0, name, qtype, result, rule, source, reply=None):
        if not self.log_on:
            return
        rcode = (reply[3] & 0x0F) if reply and len(reply) > 3 else 0
        e = {"t": round(t0, 3), "d": name, "q": QTYPES.get(qtype, str(qtype)), "r": result,
             "ms": round((time.time() - t0) * 1000, 1)}
        if rule:
            e["rule"] = rule
        if source:
            e["src"] = source
        if rcode == 3:
            e["nx"] = 1                     # name does not exist
        self.qlog.appendleft(e)
        try:
            self.qlog_q.put_nowait(e)
        except queue.Full:
            pass

    @property
    def log_on(self):
        return getattr(self, "_log_on", True)

    def _qlog_writer(self):
        f, day = None, ""
        last_prune = 0
        while True:
            e = self.qlog_q.get()
            try:
                d = time.strftime("%Y-%m-%d", time.localtime(e["t"]))
                if d != day:
                    if f:
                        f.close()
                    self.qlog_dir.mkdir(exist_ok=True)
                    f, day = open(self.qlog_dir / (d + ".jsonl"), "a", encoding="utf-8"), d
                f.write(json.dumps(e, separators=(",", ":")) + "\n")
                if self.qlog_q.empty():
                    f.flush()
                if time.time() - last_prune > 3600:
                    last_prune = time.time()
                    self._prune_logs()
            except Exception:
                log.exception("dns log write")

    def _prune_logs(self):
        keep = int(self.cfg().get("dns_log_days", 7) or 7)
        cutoff = time.strftime("%Y-%m-%d", time.localtime(time.time() - keep * 86400))
        for p in self.qlog_dir.glob("*.jsonl"):
            if p.stem < cutoff:
                try:
                    p.unlink()
                except OSError:
                    pass

    def log_days(self):
        return sorted((p.stem for p in self.qlog_dir.glob("*.jsonl")), reverse=True) if self.qlog_dir.exists() else []

    def query_log(self, args):
        day = args.get("day") or ""
        flt = args.get("filter", "all")
        needle = (args.get("q") or "").strip().lower()
        limit = min(int(args.get("limit", 300)), 5000)
        if day:
            rows = []
            p = self.qlog_dir / (os.path.basename(day) + ".jsonl")
            if p.exists():
                with open(p, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        try:
                            rows.append(json.loads(line))
                        except ValueError:
                            pass
            rows.reverse()
        else:
            rows = list(self.qlog)
        top, topb, counts = collections.Counter(), collections.Counter(), collections.Counter()
        out = []
        for e in rows:
            counts[e["r"]] += 1
            base = ".".join(e["d"].split(".")[-2:])
            (topb if e["r"] == "blocked" else top)[base] += 1
            if flt != "all" and e["r"] != flt:
                continue
            if needle and needle not in e["d"]:
                continue
            if len(out) < limit:
                out.append(e)
        return {"rows": out, "total": len(rows), "counts": dict(counts), "top": top.most_common(12),
                "top_blocked": topb.most_common(12), "days": self.log_days(), "day": day,
                "enabled": self.log_on}

    def _blocked(self, name, hit):
        self.stats["blocked"] += 1
        dom, source = hit
        self.top[dom] += 1
        now = time.time()
        self.recent.appendleft({"t": now, "domain": name, "rule": dom, "source": source})
        if now - self.last_notify.get(dom, 0) > 600:
            self.last_notify[dom] = now
            self.event("web", "warning", "Blocked dangerous website: " + name, "",
                       {"rule": dom, "source": source}, notify=self.cfg().get("notify", True))

    def _udp_loop(self, s):
        while not self.stop_ev.is_set():
            try:
                q, addr = s.recvfrom(4096)
            except OSError:
                if self.stop_ev.is_set():
                    return
                continue
            self.pool.submit(self._udp_answer, s, q, addr)

    def _udp_answer(self, s, q, addr):
        try:
            s.sendto(self.resolve(q), addr)
        except Exception:
            self.stats["errors"] += 1

    def _tcp_loop(self, s):
        while not self.stop_ev.is_set():
            try:
                c, _ = s.accept()
            except OSError:
                if self.stop_ev.is_set():
                    return
                continue
            self.pool.submit(self._tcp_conn, c)

    def _tcp_conn(self, c):
        try:
            c.settimeout(5)
            while True:
                hdr = c.recv(2)
                if len(hdr) < 2:
                    break
                n = struct.unpack(">H", hdr)[0]
                q = Upstream._recv(c, n)
                r = self.resolve(q)
                c.sendall(struct.pack(">H", len(r)) + r)
        except Exception:
            pass
        finally:
            c.close()

    def _bind(self):
        for fam, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            u = socket.socket(fam, socket.SOCK_DGRAM)
            u.bind((addr, 53))
            t = socket.socket(fam, socket.SOCK_STREAM)
            t.bind((addr, 53))
            t.listen(64)
            self.socks += [u, t]
            threading.Thread(target=self._udp_loop, args=(u,), daemon=True, name="dns-udp").start()
            threading.Thread(target=self._tcp_loop, args=(t,), daemon=True, name="dns-tcp").start()

    # ---- system DNS settings
    def _backup_path(self):
        return self.dir / "dns-backup.json"

    def _adapters(self):
        rows = ps_json("Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription "
                       "-notmatch 'WireGuard|Loopback' } | Select-Object ifIndex, Name, InterfaceGuid")
        return [r for r in rows if r.get("ifIndex")]

    @staticmethod
    def _static_ns(guid):
        out = {}
        for fam, key in (("v4", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\%s"),
                         ("v6", r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\%s")):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key % guid) as k:
                    out[fam] = winreg.QueryValueEx(k, "NameServer")[0]
            except OSError:
                out[fam] = ""
        return out

    def _servers(self):
        up = UPSTREAMS.get(self.cfg().get("upstream"), UPSTREAMS["quad9"])
        s = ["127.0.0.1", "::1"]
        if self.cfg().get("fallback_dns", True):
            s += [up["ips"][0], up["v6"]]
        return s

    def apply_dns(self, quiet=False):
        try:
            backup = json.loads(self._backup_path().read_text())
        except Exception:
            backup = {}
        servers = self._servers()
        applied = []
        for a in self._adapters():
            guid = a["InterfaceGuid"]
            if guid not in backup:
                ns = self._static_ns(guid)
                if "127.0.0.1" in ns.get("v4", ""):
                    ns = {"v4": "", "v6": ""}          # left over from a crash - original was DHCP
                backup[guid] = dict(ns, ifIndex=a["ifIndex"], name=a["Name"])
                self._backup_path().write_text(json.dumps(backup, indent=1))
            cur = self._static_ns(guid)
            if cur.get("v4", "").replace(" ", ",").split(",")[:1] != ["127.0.0.1"]:
                ps("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses %s"
                   % (int(a["ifIndex"]), ",".join("'%s'" % s for s in servers)))
                if quiet:
                    log.info("web: DNS filter applied to new adapter %s", a["Name"])
            applied.append(a["Name"])
        ps("Clear-DnsClientCache", check=False)
        self.applied = applied

    def restore_dns(self):
        try:
            backup = json.loads(self._backup_path().read_text())
        except Exception:
            return
        for guid, b in backup.items():
            idx = int(b["ifIndex"])
            try:
                saved = [s for s in (b.get("v4", "") + "," + b.get("v6", "")).replace(" ", ",").split(",") if s]
                if saved:
                    ps("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses %s"
                       % (idx, ",".join("'%s'" % s for s in saved)), check=False)
                else:
                    ps("Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses" % idx, check=False)
            except Exception:
                log.exception("restore dns %s", b.get("name"))
        ps("Clear-DnsClientCache", check=False)
        self._backup_path().unlink()
        self.applied = []

    def _policies(self, on):
        bpath = self.dir / "policy-backup.json"
        if on:
            backup = {}
            if bpath.exists():
                backup = json.loads(bpath.read_text())
            for key, name, typ, val in BROWSER_POLICIES:
                tag = key + "|" + name
                with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_ALL_ACCESS) as k:
                    if tag not in backup:
                        try:
                            backup[tag] = list(winreg.QueryValueEx(k, name))
                        except OSError:
                            backup[tag] = None
                    winreg.SetValueEx(k, name, 0, typ, val)
            bpath.write_text(json.dumps(backup))
        elif bpath.exists():
            backup = json.loads(bpath.read_text())
            for tag, old in backup.items():
                key, name = tag.split("|", 1)
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_ALL_ACCESS) as k:
                        if old is None:
                            winreg.DeleteValue(k, name)
                        else:
                            winreg.SetValueEx(k, name, 0, old[1], old[0])
                except OSError:
                    pass
            bpath.unlink()

    # ---- lifecycle
    def start(self):
        self.stop_ev.clear()
        self._log_on = bool(self.cfg().get("dns_log", True))
        self._load_lists()
        up = UPSTREAMS.get(self.cfg().get("upstream"), UPSTREAMS["quad9"])
        self.up = Upstream(up["ips"], up["host"])
        self.pool = concurrent.futures.ThreadPoolExecutor(32, thread_name_prefix="dns")
        try:
            self._bind()
        except OSError as e:
            raise RuntimeError("cannot listen on 127.0.0.1:53 (%s) - another DNS service is using it" % e)
        # sanity check before pointing Windows at ourselves
        test = bytes.fromhex("abcd01000001000000000000") + b"\x07example\x03com\x00\x00\x01\x00\x01"
        try:
            self.up.query(test)
        except OSError as e:
            raise RuntimeError("upstream DNS unreachable: %s" % e)
        self.apply_dns()
        self._policies(self.cfg().get("block_browser_doh", True))
        threading.Thread(target=self._feed_loop, daemon=True, name="web-feeds").start()
        self.event("web", "info", "Web Protection on - %d dangerous domains blocked, DNS via %s"
                   % (len(self.blocklist), up["label"]))

    def stop(self):
        self.stop_ev.set()
        try:
            self.restore_dns()
        finally:
            self._policies(False)
            for s in self.socks:
                try:
                    s.close()
                except OSError:
                    pass
            self.socks = []
            if self.pool:
                self.pool.shutdown(wait=False, cancel_futures=True)
            if self.up:
                self.up.close()

    def recover(self):
        """Agent start with the module off: undo anything a crash left behind."""
        if self._backup_path().exists():
            log.warning("web: restoring DNS settings left over from a previous run")
            self.restore_dns()
        self._policies(False)

    def on_settings(self):
        self._log_on = bool(self.cfg().get("dns_log", True))
        self._load_lists()
        up = UPSTREAMS.get(self.cfg().get("upstream"), UPSTREAMS["quad9"])
        if self.up and self.up.host != up["host"]:
            self.up.close()
            self.up = Upstream(up["ips"], up["host"])
        self.apply_dns()
        self._policies(self.cfg().get("block_browser_doh", True))

    def status(self):
        up = UPSTREAMS.get(self.cfg().get("upstream"), UPSTREAMS["quad9"])
        return {"domains": len(self.blocklist), "queries": self.stats["queries"],
                "blocked": self.stats["blocked"], "errors": self.stats["errors"],
                "upstream": up["label"], "transport": self.up.mode if self.up else "",
                "adapters": self.applied, "recent": list(self.recent)[:25],
                "top": self.top.most_common(10), "feeds": self.feed_info, "feeds_busy": self.feeds_busy,
                "feeds_pending": self.built_feeds is not None and set(self.built_feeds) != set(self.enabled_feeds()),
                "dns_log": self.log_on, "log_size": len(self.qlog)}

    def action(self, name, args):
        if name == "update_feeds":
            threading.Thread(target=self.update_feeds, kwargs={"force": True}, daemon=True).start()
            return {"ok": True}
        if name == "dns_log":
            return self.query_log(args)
        if name == "dns_log_clear":
            self.qlog.clear()
            for p in self.log_days():
                try:
                    (self.qlog_dir / (p + ".jsonl")).unlink()
                except OSError:
                    pass
            return {"ok": True}
        if name == "test":
            d = norm_domain(args.get("domain", ""))
            if not d:
                raise ValueError("not a domain name")
            hit = self.check(d)
            return {"domain": d, "blocked": bool(hit), "rule": hit[0] if hit else None,
                    "source": hit[1] if hit else None}
        if name in ("allow", "block", "unallow", "unblock"):
            d = norm_domain(args.get("domain", ""))
            if not d:
                raise ValueError("not a domain name")
            key = "allow_domains" if name in ("allow", "unallow") else "block_domains"
            lst = [x for x in self.cfg().get(key, []) if x != d]
            if name in ("allow", "block"):
                lst.append(d)
            self.save_cfg({key: lst})
            self._load_lists()
            ps("Clear-DnsClientCache", check=False)
            return {"ok": True, key: lst}
        return super().action(name, args)
