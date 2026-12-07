r"""nAV self-update from GitHub releases.

Checks https://github.com/<repo>/releases/latest every few hours. A newer release's
nAV-Setup-<version>.exe is downloaded to C:\ProgramData\nAV\updates (admin-only), checked
against the SHA-256 GitHub publishes for the asset, and run silently by a one-time elevated
scheduled task - a separate task because setup stops the agent (and would kill its children).
Modes (config "app_update.mode"): "install" (default) | "notify" | "off".
"""
import hashlib
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request

import actions
import config
import store

log = logging.getLogger("appupdate")
DIR = config.DATA_DIR / "updates"
TASK = "nAV Update"
UA = {"User-Agent": "nAV-updater", "Accept": "application/vnd.github+json"}


def current_version():
    try:
        return (config.ROOT / "VERSION").read_text("utf-8").strip()
    except OSError:
        return "0.0.0"


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3]) or (0,)


def installed():
    """Only a real install updates itself - never a source checkout."""
    pf = os.path.normcase(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "nAV"))
    return os.path.normcase(str(config.ROOT)) == pf


class AppUpdater:
    def __init__(self):
        self.st = {"current": current_version(), "latest": "", "checked": 0, "state": "idle", "error": "",
                   "notes": "", "url": "", "published": "", "progress": 0}
        self._asset = None
        self._busy = threading.Lock()
        self._wake = threading.Event()

    def cfg(self):
        return config.load().get("app_update", {})

    def status(self):
        return dict(self.st, mode=self.cfg().get("mode", "install"), installed=installed(),
                    available=vtuple(self.st["latest"]) > vtuple(self.st["current"]))

    # ---- check
    def check(self):
        repo = self.cfg().get("repo", "nirli-439/nAV")
        req = urllib.request.Request("https://api.github.com/repos/%s/releases/latest" % repo, headers=UA)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                rel = json.loads(r.read())
        except urllib.error.HTTPError as e:
            self.st.update(checked=time.time(), latest="", error="No nAV release published on GitHub yet" if e.code == 404
                          else "GitHub: HTTP %d" % e.code)
            return False
        except Exception as e:
            self.st.update(checked=time.time(), error="Can't reach GitHub: %s" % e)
            return False
        asset = next((a for a in rel.get("assets", []) if re.fullmatch(r"nAV-Setup-.*\.exe", a.get("name", ""))), None)
        self.st.update(latest=rel.get("tag_name", "").lstrip("v"), notes=(rel.get("body") or "")[:4000],
                       url=rel.get("html_url", ""), published=rel.get("published_at", ""),
                       checked=time.time(), error="" if asset else "Release has no nAV-Setup .exe")
        self._asset = asset
        return bool(asset) and vtuple(self.st["latest"]) > vtuple(self.st["current"])

    # ---- download + verify + run
    def install(self):
        if not self._busy.acquire(blocking=False):
            return {"error": "an update is already in progress"}
        try:
            if not installed():
                raise RuntimeError("this copy runs from source - updates only apply to an installed nAV")
            if not self._asset and not self.check():
                raise RuntimeError(self.st["error"] or "nAV is up to date")
            a = self._asset
            want = (a.get("digest") or "").partition("sha256:")[2].lower()
            if not re.fullmatch(r"[0-9a-f]{64}", want):
                raise RuntimeError("GitHub didn't publish a SHA-256 for the installer - not installing it")
            DIR.mkdir(parents=True, exist_ok=True)
            exe = DIR / a["name"]
            self.st.update(state="downloading", progress=0, error="")
            h, done = hashlib.sha256(), 0
            req = urllib.request.Request(a["browser_download_url"], headers={"User-Agent": UA["User-Agent"]})
            with urllib.request.urlopen(req, timeout=60) as r, open(str(exe) + ".part", "wb") as f:
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
                    h.update(chunk)
                    done += len(chunk)
                    self.st["progress"] = int(100 * done / max(1, a.get("size") or done))
            if h.hexdigest() != want:
                os.remove(str(exe) + ".part")
                raise RuntimeError("downloaded installer doesn't match GitHub's SHA-256 - deleted it")
            os.replace(str(exe) + ".part", exe)
            self.trust_installer(exe, want)
            self.st.update(state="installing", progress=100)
            store.add_event("update", "info", "Installing nAV %s" % self.st["latest"], str(exe), "appupdate")
            actions.notify("Updating nAV to %s" % self.st["latest"],
                           "Protection restarts in about a minute.", "updates", "info")
            self._run(exe)
            return {"ok": True}
        except Exception as e:
            log.exception("app update")
            self.st.update(state="error", error=str(e))
            store.add_event("error", "warning", "nAV update failed: %s" % e, "", "appupdate")
            return {"error": str(e)}
        finally:
            self._busy.release()

    def trust_installer(self, exe, sha256):
        """The installer is verified against GitHub's SHA-256, so don't let the heuristics flag it:
        allowlist its hash, and for a few minutes the setup loader Inno unpacks into %TEMP%
        (is-XXXX.tmp\\nAV-Setup-<ver>.tmp - a new hash every build, gone after setup)."""
        try:
            store.allow_add(sha256, str(exe), "nAV %s installer (SHA-256 verified)" % self.st["latest"])
        except Exception:
            log.exception("allowlist installer")
        tmp = os.environ.get("TEMP") or os.path.join(os.environ.get("LOCALAPPDATA", ""), "Temp")
        actions.trust_temporarily(os.path.join(tmp, "is-*.tmp", exe.stem + ".tmp"), 900)

    def _run(self, exe):
        from modules import ps
        user = "%s\\%s" % (os.environ.get("USERDOMAIN", ""), os.environ.get("USERNAME", ""))
        q = lambda s: "'" + str(s).replace("'", "''") + "'"
        ps("$a = New-ScheduledTaskAction -Execute %s -Argument %s; "
           "$p = New-ScheduledTaskPrincipal -UserId %s -LogonType Interactive -RunLevel Highest; "
           "Register-ScheduledTask -TaskName %s -Action $a -Principal $p -Force | Out-Null; "
           "Start-ScheduledTask -TaskName %s"
           % (q(exe), q('/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /LOG="%s"' % (DIR / "setup.log")),
              q(user), q(TASK), q(TASK)), timeout=60)

    # ---- background
    def _after_update(self):
        """First start after an update: tell the user, tidy up the one-time task and old installers."""
        mark = DIR / "last_version"
        try:
            last = mark.read_text("utf-8").strip()
        except OSError:
            last = ""
        if last and vtuple(last) < vtuple(self.st["current"]):
            store.add_event("update", "info", "nAV updated %s -> %s" % (last, self.st["current"]), "", "appupdate")
            actions.notify("nAV updated to %s" % self.st["current"], "You're on the latest version.", "updates", "info")
        DIR.mkdir(parents=True, exist_ok=True)
        mark.write_text(self.st["current"], "utf-8")
        for f in DIR.glob("nAV-Setup-*.exe*"):
            try:
                f.unlink()
            except OSError:
                pass
        try:
            from modules import ps
            ps("Unregister-ScheduledTask -TaskName '%s' -Confirm:$false -ErrorAction SilentlyContinue" % TASK,
               check=False)
        except Exception:
            pass

    def loop(self, busy=lambda: False):
        self._after_update()
        self._wake.wait(120)                       # let the agent settle after boot
        while True:
            c = self.cfg()
            mode = c.get("mode", "install")
            if mode != "off":
                try:
                    newer = self.check()
                    if newer and mode == "install" and installed() and not busy():
                        self.install()
                    elif newer and self.st.get("notified") != self.st["latest"]:
                        self.st["notified"] = self.st["latest"]
                        actions.notify("nAV %s is available" % self.st["latest"],
                                       "Open nAV > Settings to install it.", "updates", "info")
                except Exception:
                    log.exception("update check")
            self._wake.clear()
            self._wake.wait(3600 * max(1, float(c.get("check_every_hours", 6))))

    def start(self, busy):
        threading.Thread(target=self.loop, args=(busy,), daemon=True, name="appupdate").start()

    def check_now(self):
        newer = self.check()
        return dict(self.status(), newer=newer)
