r"""VPN - secure your connection with WireGuard.

Uses the official WireGuard for Windows client (downloaded from download.wireguard.com,
Authenticode signer verified as "WireGuard LLC" before installing). You bring a WireGuard
configuration from any provider (Proton VPN Free, Mullvad, IVPN, your own server...),
import it in the dashboard, and connect / disconnect from there. Full-tunnel configs
(AllowedIPs = 0.0.0.0/0) get WireGuard's built-in kill switch. When Web Protection is on,
DNS inside the tunnel is routed through the nAV filter as well.
"""
import json
import logging
import os
import re
import time

import psutil

import config
from modules import Module, download, fetch_text, module_dir, require_signer, run

log = logging.getLogger("vpn")
WG_DIR = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "WireGuard")
WG_EXE = os.path.join(WG_DIR, "wireguard.exe")
WG_CLI = os.path.join(WG_DIR, "wg.exe")
NAME_RX = re.compile(r"^[A-Za-z0-9_=+.-]{1,32}$")


def parse_conf(text):
    sec, out, peers = None, {"Interface": {}}, []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            sec = line.strip("[]").strip()
            if sec == "Peer":
                peers.append({})
            continue
        k, _, v = line.partition("=")
        k, v = k.strip(), v.strip()
        if sec == "Interface":
            out["Interface"][k] = v
        elif sec == "Peer" and peers:
            peers[-1][k] = v
    out["Peers"] = peers
    return out


class VPN(Module):
    notify_category = "vpn"
    id = "vpn"
    name = "VPN"
    summary = ("Encrypts all your internet traffic through a WireGuard VPN - safe on public Wi-Fi and hides "
               "your browsing from the local network and ISP. Bring a WireGuard config from any provider "
               "(e.g. Proton VPN Free) or your own server. Includes a kill switch for full-tunnel configs.")
    needs_admin = True
    keep_on_exit = True
    software = [{"name": "WireGuard for Windows", "url": "https://www.wireguard.com/",
                 "about": "Official open-source VPN client. Downloaded and installed automatically "
                          "(signature verified) when you turn this module on."}]

    def __init__(self, agent):
        super().__init__(agent)
        self.dir = module_dir("vpn")
        self.tdir = self.dir / "tunnels"

    # ---- software
    def installed(self):
        return os.path.isfile(WG_EXE)

    def install(self):
        self.busy = "downloading WireGuard"
        page = fetch_text("https://download.wireguard.com/windows-client/")
        vers = re.findall(r"wireguard-amd64-([0-9.]+)\.msi", page)
        if not vers:
            raise RuntimeError("could not find the WireGuard installer on download.wireguard.com")
        ver = max(vers, key=lambda v: tuple(int(x) for x in v.split(".")))
        msi = self.dir / ("wireguard-amd64-%s.msi" % ver)
        download("https://download.wireguard.com/windows-client/wireguard-amd64-%s.msi" % ver, msi)
        self.busy = "verifying WireGuard signature"
        require_signer(msi, "WireGuard LLC")
        self.busy = "installing WireGuard %s" % ver
        r = run(["msiexec.exe", "/i", str(msi), "/qn", "/norestart", "DO_NOT_LAUNCH=1"], timeout=600)
        if r.returncode not in (0, 3010) or not self.installed():
            raise RuntimeError("WireGuard installer failed (code %d)" % r.returncode)
        try:
            msi.unlink()
        except OSError:
            pass
        self.event("vpn", "info", "WireGuard %s installed" % ver)

    def software_status(self):
        ver = None
        if self.installed():
            try:
                r = run([WG_CLI, "--version"], timeout=10)
                m = re.search(r"v([0-9.]+)", r.stdout)
                ver = m.group(1) if m else None
            except Exception:
                pass
        return [{"name": "WireGuard for Windows", "installed": self.installed(),
                 "detail": ("version %s" % ver) if ver else ("installed" if self.installed() else "not installed")}]

    # ---- tunnels
    def _secure_dir(self):
        self.tdir.mkdir(parents=True, exist_ok=True)
        run(["icacls", str(self.tdir), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F",
             "*S-1-5-32-544:(OI)(CI)F"], timeout=30)

    def tunnels(self):
        out = []
        if not self.tdir.exists():
            return out
        active = self.active()
        for p in sorted(self.tdir.glob("*.orig.conf")):
            name = p.name[:-len(".orig.conf")]
            c = parse_conf(p.read_text(encoding="utf-8", errors="replace"))
            peer = c["Peers"][0] if c["Peers"] else {}
            full = any(x.strip() in ("0.0.0.0/0", "::/0") for x in peer.get("AllowedIPs", "").split(","))
            out.append({"name": name, "endpoint": peer.get("Endpoint", ""), "address": c["Interface"].get("Address", ""),
                        "dns": c["Interface"].get("DNS", ""), "full_tunnel": full, "connected": name in active})
        return out

    @staticmethod
    def active():
        names = []
        try:
            for s in psutil.win_service_iter():
                n = s.name()
                if n.startswith("WireGuardTunnel$") and s.status() == "running":
                    names.append(n.split("$", 1)[1])
        except Exception:
            pass
        return names

    def import_conf(self, name, text):
        if not NAME_RX.match(name or ""):
            raise ValueError("Tunnel name: 1-32 characters, letters, digits and _ = + . - only")
        c = parse_conf(text)
        if not c["Interface"].get("PrivateKey") or not c["Peers"] or not c["Peers"][0].get("PublicKey"):
            raise ValueError("That is not a WireGuard configuration (needs [Interface] PrivateKey and a [Peer])")
        self._secure_dir()
        (self.tdir / (name + ".orig.conf")).write_text(text.replace("\r\n", "\n"), encoding="utf-8")
        self.event("vpn", "info", "VPN configuration imported: " + name)
        return {"ok": True}

    def _effective(self, name):
        text = (self.tdir / (name + ".orig.conf")).read_text(encoding="utf-8")
        web = self.agent.modules.mods.get("web") if getattr(self.agent, "modules", None) else None
        if self.cfg().get("use_web_dns", True) and web and web.running:
            lines, seen = [], False
            for line in text.splitlines():
                if re.match(r"\s*DNS\s*=", line, re.I):
                    line, seen = "DNS = 127.0.0.1", True
                lines.append(line)
            if not seen:
                i = next((n for n, l in enumerate(lines) if l.strip() == "[Interface]"), 0)
                lines.insert(i + 1, "DNS = 127.0.0.1")
            text = "\n".join(lines) + "\n"
        p = self.tdir / (name + ".conf")
        p.write_text(text, encoding="utf-8")
        return p

    def connect(self, name):
        if not self.installed():
            raise RuntimeError("WireGuard is not installed yet")
        for a in self.active():
            if a != name:
                self.disconnect(a)
        if name in self.active():
            return
        r = run([WG_EXE, "/installtunnelservice", str(self._effective(name))], timeout=60)
        if r.returncode != 0:
            raise RuntimeError("WireGuard could not start the tunnel: %s" % (r.stderr or r.stdout).strip()[:300])
        for _ in range(20):
            if name in self.active():
                break
            time.sleep(0.5)
        self.event("vpn", "info", "VPN connected: " + name, notify=True)

    def disconnect(self, name):
        run([WG_EXE, "/uninstalltunnelservice", name], timeout=60)
        self.event("vpn", "warning", "VPN disconnected: " + name, notify=True)

    def stats(self, name):
        try:
            r = run([WG_CLI, "show", name, "dump"], timeout=10)
        except Exception:
            return {}
        lines = [l.split("\t") for l in r.stdout.strip().splitlines()]
        if len(lines) < 2:
            return {}
        p = lines[1]
        try:
            return {"endpoint": p[2], "latest_handshake": int(p[4]), "rx": int(p[5]), "tx": int(p[6])}
        except (IndexError, ValueError):
            return {}

    # ---- lifecycle
    def start(self):
        if not self.installed():
            self.install()
        self.busy = ""
        auto = self.cfg().get("auto_connect", "")
        if auto and (self.tdir / (auto + ".orig.conf")).exists():
            try:
                self.connect(auto)
            except Exception as e:
                log.warning("auto-connect %s: %s", auto, e)
                self.error = str(e)

    def stop(self):
        for a in self.active():
            if (self.tdir / (a + ".orig.conf")).exists():
                self.disconnect(a)

    def on_settings(self):
        pass

    def status(self):
        act = self.active()
        return {"tunnels": self.tunnels(), "active": act,
                "stats": {a: self.stats(a) for a in act}, "auto_connect": self.cfg().get("auto_connect", "")}

    def action(self, name, args):
        if name == "import":
            return self.import_conf(args.get("name", "").strip(), args.get("conf", ""))
        if name == "connect":
            self.connect(args["name"])
            return {"ok": True}
        if name == "disconnect":
            self.disconnect(args["name"])
            return {"ok": True}
        if name == "delete":
            n = args["name"]
            if not NAME_RX.match(n):
                raise ValueError("bad name")
            if n in self.active():
                self.disconnect(n)
            for suffix in (".orig.conf", ".conf"):
                try:
                    (self.tdir / (n + suffix)).unlink()
                except OSError:
                    pass
            if self.cfg().get("auto_connect") == n:
                self.save_cfg({"auto_connect": ""})
            return {"ok": True}
        return super().action(name, args)
