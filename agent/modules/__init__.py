r"""Add-on protection modules.

Every module can be switched on/off from the dashboard (Protection tab). A module that
needs third-party software (e.g. WireGuard for the VPN) downloads it from the official
source and verifies its Authenticode signer before installing it.
"""
import json
import logging
import os
import re
import subprocess
import threading
import time
import urllib.request

import config
import store

log = logging.getLogger("modules")
NO_WINDOW = 0x08000000
UA = {"User-Agent": "nAV/0.3"}


# ---------------------------------------------------------------- helpers
def _env():
    # A PSModulePath inherited from PowerShell 7 breaks module autoloading in Windows PowerShell 5.1
    e = dict(os.environ)
    sysroot = e.get("SystemRoot", r"C:\Windows")
    e["PSModulePath"] = os.pathsep.join([
        os.path.join(e.get("ProgramFiles", r"C:\Program Files"), "WindowsPowerShell", "Modules"),
        os.path.join(sysroot, "system32", "WindowsPowerShell", "v1.0", "Modules")])
    return e


def run(cmd, timeout=60, check=False):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, creationflags=NO_WINDOW,
                       errors="replace", env=_env(), stdin=subprocess.DEVNULL)
    if check and r.returncode != 0:
        raise RuntimeError("%s failed (%d): %s" % (cmd[0], r.returncode, (r.stderr or r.stdout).strip()[:300]))
    return r


_PS_QUOTES = re.compile("(['" + "".join(map(chr, (0x2018, 0x2019, 0x201A, 0x201B))) + "])")


def psq(s):
    """PowerShell single-quoted literal. PowerShell also ends such a string at typographic quotes, so a file name
    with one could otherwise run commands as administrator: double all of them."""
    return "'" + _PS_QUOTES.sub(r"\1\1", str(s)) + "'"


def ps(script, timeout=60, check=True):
    """Run a PowerShell snippet; returns stdout."""
    r = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip()[:400])
    return r.stdout


def ps_json(script, timeout=60):
    out = ps(script + " | ConvertTo-Json -Depth 4 -Compress", timeout).strip()
    if not out:
        return []
    v = json.loads(out)
    return v if isinstance(v, list) else [v]


def download(url, dest, timeout=120):
    req = urllib.request.Request(url, headers=UA)
    tmp = str(dest) + ".part"
    with urllib.request.urlopen(req, timeout=timeout) as r, open(tmp, "wb") as f:
        while True:
            b = r.read(1 << 16)
            if not b:
                break
            f.write(b)
    os.replace(tmp, dest)
    return dest


def fetch_text(url, timeout=120):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def signer_of(path):
    """(status, signer subject CN) via Get-AuthenticodeSignature."""
    out = ps("$s = Get-AuthenticodeSignature -LiteralPath %s; \"$($s.Status)|$($s.SignerCertificate.Subject)\""
             % psq(path))
    status, _, subj = out.strip().partition("|")
    return status, subj


def require_signer(path, expected_cn):
    status, subj = signer_of(path)
    if status != "Valid" or ("CN=%s," % expected_cn) not in (subj + ","):
        raise RuntimeError("Signature check failed for %s: %s / %s" % (os.path.basename(str(path)), status, subj))


def module_dir(mid):
    d = config.DATA_DIR / "modules" / mid
    d.mkdir(parents=True, exist_ok=True)
    return d


# ---------------------------------------------------------------- base class
class Module:
    id = ""
    name = ""
    summary = ""
    needs_admin = False
    software = []          # [{"name":..., "about":..., "url":...}] shown in the UI

    def __init__(self, agent):
        self.agent = agent
        self.running = False
        self.error = ""
        self.busy = ""
        self.lock = threading.RLock()

    # config ----------------------------------------------------------
    def _section(self, cfg):
        return cfg["modules"][self.id]

    def cfg(self):
        return self._section(config.load())

    def save_cfg(self, vals):
        cfg = config.load()
        self._section(cfg).update(vals)
        config.save(cfg)

    def enabled(self):
        return bool(self.cfg().get("enabled"))

    # lifecycle (override) --------------------------------------------
    def start(self):
        pass

    def stop(self):
        pass

    def status(self):
        return {}

    def software_status(self):
        return []

    def action(self, name, args):
        raise ValueError("unknown action " + name)

    def recover(self):
        """Called at agent start while the module is off: undo leftovers of a crash."""

    def on_settings(self):
        """Called after settings changed while running."""
        if self.running:
            self.stop()
            self.start()

    notify_category = "modules"

    def event(self, kind, severity, title, path="", extra=None, notify=False):
        store.add_event(kind, severity, title, path, self.id, extra or {})
        if notify:
            import actions
            actions.notify(self.name, title + ("\n" + path if path else ""), self.notify_category,
                           "critical" if severity == "critical" else "warning" if severity == "warning" else "info")

    def info(self):
        try:
            st = self.status() if self.running else {}
        except Exception as e:
            st = {"error": str(e)}
        try:
            sw = self.software_status()
        except Exception as e:
            sw = [{"name": "?", "error": str(e)}]
        return {"id": self.id, "name": self.name, "summary": self.summary, "enabled": self.enabled(),
                "running": self.running, "error": self.error, "busy": self.busy,
                "needs_admin": self.needs_admin, "software": sw, "status": st, "settings": self.cfg()}


# ---------------------------------------------------------------- manager
class Manager:
    def __init__(self, agent, classes):
        self.agent = agent
        self.mods = {}
        for c in classes:
            self.mods[c.id] = c(agent)

    def get(self, mid):
        m = self.mods.get(mid)
        if not m:
            raise KeyError("no module " + mid)
        return m

    def start_enabled(self):
        for m in self.mods.values():
            if not m.enabled():
                try:
                    m.recover()
                except Exception:
                    log.exception("module %s recover", m.id)
                continue
            if True:
                threading.Thread(target=self._start, args=(m,), daemon=True, name="mod-" + m.id).start()

    def _start(self, m):
        with m.lock:
            if m.running:
                return True
            if m.needs_admin and not self.agent.admin and not os.environ.get("AKAV_DEV_MODULES"):
                m.error = "needs the agent to run as administrator"
                return False
            m.busy = "starting"
            try:
                m.start()
                m.running, m.error = True, ""
                log.info("module %s started", m.id)
                return True
            except Exception as e:
                log.exception("module %s failed to start", m.id)
                m.error = str(e)
                try:
                    m.stop()
                except Exception:
                    pass
                return False
            finally:
                m.busy = ""

    def _stop(self, m):
        with m.lock:
            if not m.running:
                return
            m.busy = "stopping"
            try:
                m.stop()
            except Exception as e:
                log.exception("module %s stop", m.id)
                m.error = str(e)
            finally:
                m.running, m.busy = False, ""

    def set_enabled(self, mid, on):
        m = self.get(mid)
        m.save_cfg({"enabled": bool(on)})

        def work():
            import actions
            if on:
                ok = self._start(m)
                store.add_event("module", "info" if ok else "warning",
                                "%s %s" % (m.name, "enabled" if ok else "failed to start: " + m.error), "", "user")
                actions.notify(m.name + (" is on" if ok else " could not start"),
                               "Protection module enabled." if ok else m.error, "modules", "info" if ok else "warning")
            else:
                self._stop(m)
                m.error = ""
                store.add_event("module", "warning", "%s turned off" % m.name, "", "user")
                actions.notify(m.name + " is off", "This protection module was turned off.", "modules", "warning")
        threading.Thread(target=work, daemon=True, name="mod-toggle-" + mid).start()
        return {"ok": True}

    def update_settings(self, mid, vals):
        m = self.get(mid)
        vals = {k: v for k, v in vals.items() if k != "enabled"}
        m.save_cfg(vals)
        saved = m.cfg()

        def same(a, b):
            if isinstance(a, dict) and isinstance(b, dict):
                return all(same(v, b.get(k)) for k, v in a.items())
            return a == b
        bad = [k for k, v in vals.items() if not same(v, saved.get(k))]
        if m.running:
            threading.Thread(target=self._restart_settings, args=(m,), daemon=True).start()
        store.add_event("module", "info", "%s settings changed" % m.name, ", ".join(sorted(vals)), "user")
        return dict(m.info(), saved_ok=not bad, unsaved=bad, applying=m.running)

    def _restart_settings(self, m):
        with m.lock:
            try:
                m.on_settings()
            except Exception as e:
                log.exception("module %s settings", m.id)
                m.error = str(e)

    def action(self, mid, name, args):
        return self.get(mid).action(name, args or {})

    def list(self):
        return [m.info() for m in self.mods.values()]

    def summary(self):
        return {m.id: {"enabled": m.enabled(), "running": m.running, "error": m.error, "busy": m.busy}
                for m in self.mods.values()}

    def stop_all(self):
        for m in self.mods.values():
            if m.running and not getattr(m, "keep_on_exit", False):
                try:
                    m.stop()
                except Exception:
                    log.exception("module %s stop", m.id)
