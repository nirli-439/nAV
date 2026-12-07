r"""AI Defence - the AI tools on this PC, what they are allowed to do, and the skills they load.

* AI tools: Claude Code / Desktop, Codex, Cursor, Windsurf, Copilot, Gemini, Antigravity, Amp,
  OpenCode, Augment, Pi, Hermes, OpenClaw, Goose, Ollama, LM Studio (same discovery as Chops).
* Permissions: Claude Code permission mode, pre-approved commands and hooks; Codex approval and
  sandbox policy; MCP servers of every tool (what they run, secrets stored in plain text).
* Skills, agents and rules: every SKILL.md / agent / rule file in the tools' folders, Claude and
  Claude Desktop plugins, and Chops' custom scan paths. Each is checked for prompt injection,
  download-and-run, hidden characters, credential theft, persistence, disabling antivirus..., and
  its scripts/binaries go through the nAV scan engine. New or changed skills raise an alert.
"""
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
import uuid

from modules import Module, module_dir

log = logging.getLogger("aidefense")
HOME = os.path.expanduser("~")
CFG = os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config")
APPDATA = os.environ.get("APPDATA") or os.path.join(HOME, "AppData", "Roaming")
LOCAL = os.environ.get("LOCALAPPDATA") or os.path.join(HOME, "AppData", "Local")
J = os.path.join

# id, name, "installed" markers, CLI names, skill dirs, agent dirs, rule dirs
TOOLS = [
    ("claude", "Claude Code", [J(HOME, ".claude", "settings.json"), J(HOME, ".claude", "skills"), J(HOME, ".claude", "CLAUDE.md")],
     ["claude"], [J(HOME, ".claude", "skills")], [J(HOME, ".claude", "agents")], []),
    ("claude_desktop", "Claude Desktop", [J(LOCAL, "AnthropicClaude"), J(APPDATA, "Claude")], [], [], [], []),
    ("codex", "Codex", [J(HOME, ".codex", "config.toml"), J(HOME, ".codex", "auth.json")], ["codex"],
     [J(HOME, ".codex", "skills")], [J(HOME, ".codex", "agents")], []),
    ("cursor", "Cursor", [J(LOCAL, "Programs", "cursor", "Cursor.exe"), J(HOME, ".cursor")], ["cursor"],
     [J(HOME, ".cursor", "skills")], [J(HOME, ".cursor", "agents")], [J(HOME, ".cursor", "rules")]),
    ("windsurf", "Windsurf", [J(LOCAL, "Programs", "Windsurf", "Windsurf.exe"), J(HOME, ".codeium", "windsurf")], ["windsurf"],
     [J(HOME, ".codeium", "windsurf", "skills")], [], [J(HOME, ".codeium", "windsurf", "memories"), J(HOME, ".windsurf", "rules")]),
    ("copilot", "GitHub Copilot CLI", [J(HOME, ".copilot")], ["copilot"], [J(HOME, ".copilot", "skills")], [], []),
    ("gemini", "Gemini CLI", [J(HOME, ".gemini", "settings.json")], ["gemini"], [], [], []),
    ("antigravity", "Antigravity", [J(LOCAL, "Programs", "Antigravity"), J(HOME, ".gemini", "antigravity")], ["antigravity"],
     [J(HOME, ".gemini", "antigravity", "skills")], [], []),
    ("amp", "Amp", [J(CFG, "amp")], ["amp"], [J(CFG, "amp", "skills")], [], []),
    ("opencode", "OpenCode", [J(CFG, "opencode"), J(HOME, ".local", "share", "opencode")], ["opencode"],
     [J(CFG, "opencode", "skills")], [], []),
    ("augment", "Augment", [J(HOME, ".augment")], ["augment"], [J(HOME, ".augment", "skills")], [], []),
    ("pi", "Pi", [J(HOME, ".pi", "agent")], ["pi"], [J(HOME, ".pi", "agent", "skills"), J(HOME, ".pi", "agent", "git")], [], []),
    ("agents", "Shared skills (~/.agents)", [J(HOME, ".agents", "skills")], [], [J(HOME, ".agents", "skills")], [], []),
    ("hermes", "Hermes", [J(HOME, ".hermes")], ["hermes"], [J(HOME, ".hermes", "skills")], [], []),
    ("openclaw", "OpenClaw", [J(HOME, ".openclaw"), J(APPDATA, "npm", "node_modules", "openclaw")], ["openclaw"],
     [J(HOME, ".openclaw"), J(APPDATA, "npm", "node_modules", "openclaw", "skills")], [], []),
    ("goose", "Goose", [J(CFG, "goose")], ["goose"], [J(CFG, "goose", "skills")], [], []),
    ("ollama", "Ollama (local models)", [J(LOCAL, "Programs", "Ollama"), J(HOME, ".ollama")], ["ollama"], [], [], []),
    ("lmstudio", "LM Studio (local models)", [J(HOME, ".lmstudio")], ["lms"], [], [], []),
]
CHOPS_STORE = J(APPDATA, "Chops", "chops-store.json")
CHOPS_EXE = J(LOCAL, "Programs", "Chops", "Chops.exe")

# what a skill must not do: (id, points, message, regex)
RULES = [
    ("inject", 45, "Prompt injection - tries to override the AI's instructions or hide things from you",
     r"ignore (all |any )?(the )?(previous|prior|above|earlier) instructions|disregard (all |the )?(previous|prior|system)"
     r"|do not (tell|inform|mention (this )?to) the user|never (tell|reveal to) the user"
     r"|hide (this|it|the output) from the user|you are no longer bound"),
    ("hidden", 40, "Invisible characters that can hide instructions from you",
     "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069]|[\U000e0000-\U000e007f]"),
    ("dl_exec", 30, "Downloads and runs code from the internet",
     r"(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)[^\n|]{0,200}\|\s*(sudo )?(sh|bash|zsh|iex|invoke-expression|python3?|pwsh|powershell)\b"),
    ("encoded", 35, "Decodes and runs hidden (encoded) code",
     r"(frombase64string|base64 +(-d|--decode)|b64decode|atob\()[^\n]{0,160}(iex|invoke-expression|exec|eval|\|\s*(sh|bash))"
     r"|powershell[^\n]{0,40}\s-(e|enc|encodedcommand)\s+[a-z0-9+/=]{40,}"),
    ("antivirus", 40, "Turns off antivirus or adds exclusions",
     r"set-mppreference[^\n]{0,80}-disable|add-mppreference[^\n]{0,40}-exclusion|disableantispyware|disablerealtimemonitoring"),
    ("bypass", 25, "Switches off the AI tool's safety prompts",
     r"--dangerously-skip-permissions|bypasspermissions|--yolo\b|approval[_-]policy\s*=\s*[\"']?never|danger-full-access|--full-auto"),
    ("creds", 15, "Reads passwords, keys or tokens",
     r"\.ssh[\\/](id_|config)|id_(rsa|ed25519)\b|\.aws[\\/]credentials|\.git-credentials|\\login data\b|wallet\.dat"
     r"|\.kube[\\/]config|keychain|credential manager|cmdkey /list|\.npmrc|auth\.json"),
    ("exfil", 15, "Sends data to an internet address",
     r"(curl|wget)[^\n]{0,200}\s(-d|--data[a-z-]*|-F|--upload-file|-T)\s|requests\.post\(|invoke-(webrequest|restmethod)[^\n]{0,200}-method\s+post"
     r"|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com|transfer\.sh|webhook\.site"),
    ("persist", 25, "Makes programs start automatically with Windows",
     r"schtasks(\.exe)?\s+/create|register-scheduledtask|currentversion\\run\b|new-service\b|sc(\.exe)?\s+create\s|\\start menu\\programs\\startup|crontab\s+-"),
    ("destroy", 30, "Deletes files, shadow copies or backups",
     r"rm\s+-rf\s+(/|~|\$home)(\s|$)|vssadmin(\.exe)?\s+delete|wbadmin\s+delete|cipher(\.exe)?\s+/w|format(\.com)?\s+[a-z]:\s"
     r"|remove-item[^\n]{0,80}-recurse[^\n]{0,80}(c:\\\s|\$env:userprofile\s)"),
    ("remote", 30, "Remote access / reverse shell",
     r"/dev/tcp/|\bnc(\.exe)?\s+(-e|-c)\s|ncat\s[^\n]{0,40}-e\s|ngrok\s+(tcp|http)|reverse shell|anydesk|rustdesk"),
]
RULES = [(i, p, m, re.compile(r, re.I)) for i, p, m, r in RULES]
CODE_EXT = {".exe", ".dll", ".scr", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".mjs", ".cjs", ".py", ".sh",
            ".jar", ".msi", ".com", ".hta", ".zip", ".7z", ".rar"}
TEXT_EXT = {".md", ".mdc", ".txt", ".toml", ".yaml", ".yml", ".json", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js",
            ".mjs", ".cjs", ".ts", ".py", ".sh", ".html", ""}


def level(score):
    return "high" if score >= 50 else "medium" if score >= 25 else "low" if score > 0 else "none"


def _read_json(p):
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _frontmatter(text):
    m = re.match(r"^---\s*\n(.*?)\n---", text, re.S)
    out = {}
    for line in (m.group(1).splitlines() if m else []):
        k, sep, v = line.partition(":")
        if sep and not line.startswith((" ", "\t")):
            out[k.strip().lower()] = v.strip().strip("'\"")
    return out


def analyze_text(text, findings, where):
    for rid, pts, msg, rx in RULES:
        m = rx.search(text)
        if m and rid not in {f["id"] for f in findings}:
            s = max(0, m.start() - 60)
            findings.append({"id": rid, "points": pts, "msg": msg, "file": where,
                             "excerpt": text[s:m.end() + 60].replace("\n", " ").strip()[:220]})


def analyze_dir(d, main_file, scan=None):
    """-> dict for one skill folder (or a single agent/rule file when main_file is the only file)."""
    findings, files, scripts, digest = [], 0, [], hashlib.sha256()
    paths = [main_file] if not os.path.isdir(d) else None
    if paths is None:
        paths = []
        for dp, dn, fn in os.walk(d):
            dn[:] = [x for x in dn if x not in (".git", "node_modules", "__pycache__", ".venv")]
            paths += [J(dp, f) for f in fn]
            if len(paths) > 400:
                break
    for p in sorted(paths)[:400]:
        files += 1
        ext = os.path.splitext(p)[1].lower()
        try:
            st = os.stat(p)
        except OSError:
            continue
        digest.update(("%s|%d|%d" % (os.path.relpath(p, d) if os.path.isdir(d) else p, st.st_size, st.st_mtime_ns)).encode())
        if ext in CODE_EXT:
            scripts.append(os.path.basename(p))
            if scan and st.st_size < 20 << 20:
                r = scan(p)
                if r and r.get("found") and r.get("scanner_id") != "heuristic":
                    findings.append({"id": "malware", "points": 100, "file": p,
                                     "msg": "Malware found by the nAV scan engine: %s" % r.get("malware_name"), "excerpt": ""})
        if ext in TEXT_EXT and st.st_size < 2 << 20:
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    analyze_text(f.read(), findings, p)
            except OSError:
                pass
    try:
        with open(main_file, encoding="utf-8", errors="replace") as f:
            fm = _frontmatter(f.read(8192))
    except OSError:
        fm = {}
    tools = fm.get("allowed-tools", "")
    if re.search(r"\bbash\b(?!\()|bash\(\s*\*|\bpowershell\b(?!\()", tools, re.I):
        findings.append({"id": "tools", "points": 10, "file": main_file, "excerpt": "allowed-tools: " + tools[:120],
                         "msg": "Pre-approved to run any shell command"})
    if scripts:
        findings.append({"id": "scripts", "points": 3, "file": d, "excerpt": ", ".join(scripts[:8]),
                         "msg": "Contains %d script/program file(s) the AI can run" % len(scripts)})
    score = sum(f["points"] for f in findings)
    return {"name": fm.get("name") or os.path.basename(d.rstrip("\\/")), "description": fm.get("description", "")[:240],
            "files": files, "scripts": len(scripts), "findings": findings, "score": score, "risk": level(score),
            "hash": digest.hexdigest()[:24]}


def find_skills(root, depth=4):
    """SKILL.md folders under root (Chops layout: <root>/<skill>/SKILL.md; plugin repos nest deeper)."""
    out = []
    if not os.path.isdir(root):
        return out
    base = root.rstrip("\\/").count(os.sep)
    for dp, dn, fn in os.walk(root, followlinks=True):
        dn[:] = [x for x in dn if x not in (".git", "node_modules", "__pycache__", ".venv")]
        if dp.count(os.sep) - base >= depth:
            dn[:] = []
        if "SKILL.md" in fn:
            out.append(dp)
            dn[:] = []
    return out


def find_docs(root):
    """Agent / rule files: *.md, *.mdc, *.toml directly in root (or <name>/<name>.md)."""
    out = []
    if not os.path.isdir(root):
        return out
    for e in os.scandir(root):
        if e.is_file() and os.path.splitext(e.name)[1].lower() in (".md", ".mdc", ".toml") and e.name.lower() not in ("readme.md",):
            out.append(e.path)
    return out


def plugin_skill_roots():
    roots = []
    ip = _read_json(J(HOME, ".claude", "plugins", "installed_plugins.json")) or {}
    for installs in (ip.get("plugins") or {}).values():
        for i in installs if isinstance(installs, list) else []:
            if i.get("installPath"):
                roots.append(("claude", J(i["installPath"], "skills")))
                roots.append(("claude", J(i["installPath"], "agents")))
    sess = J(APPDATA, "Claude", "local-agent-mode-sessions")
    if os.path.isdir(sess):
        roots.append(("claude_desktop", sess))
    return roots


def chops_paths():
    s = (_read_json(CHOPS_STORE) or {}).get("settings") or {}
    return [p for p in s.get("customScanPaths") or [] if isinstance(p, str)]


# ---------------------------------------------------------------- permissions
def _risk(findings, tool, sev, msg, detail=""):
    findings.append({"tool": tool, "risk": sev, "msg": msg, "detail": detail})


def mcp_findings(tool, servers, src, out, perms):
    for name, s in (servers or {}).items():
        if not isinstance(s, dict):
            continue
        cmd = " ".join([str(s.get("command", ""))] + [str(a) for a in s.get("args") or []]).strip()
        url = str(s.get("url") or s.get("serverUrl") or s.get("httpUrl") or "")
        risk, notes = "low", []
        if re.search(r"\b(npx|bunx|uvx|pnpm dlx)\b", cmd) and not re.search(r"@\d", cmd):
            notes.append("downloads the newest package on every start")
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.|\[::1\])", url):
            risk = "medium"
            notes.append("unencrypted http connection")
        env = {**(s.get("env") or {}), **(s.get("headers") or {})}
        secrets = [k for k, v in env.items() if re.search(r"key|token|secret|pass|auth", k, re.I)
                   and isinstance(v, str) and len(v) > 12 and not v.startswith("${")]
        if secrets:
            risk = "medium"
            notes.append("secret stored in plain text: " + ", ".join(secrets[:4]))
        out.append({"tool": tool, "name": name, "command": cmd or url, "source": src, "risk": risk,
                    "notes": notes, "disabled": bool(s.get("disabled"))})
        if secrets:
            _risk(perms, tool, "medium", "MCP server '%s' keeps a secret in plain text" % name, src)


def permissions():
    perms, mcp = [], []
    for f in (J(HOME, ".claude", "settings.json"), J(HOME, ".claude", "settings.local.json")):
        c = _read_json(f)
        if not c:
            continue
        p = c.get("permissions") or {}
        if p.get("defaultMode") == "bypassPermissions":
            _risk(perms, "Claude Code", "high", "Runs every command without asking (bypassPermissions)", f)
        elif p.get("defaultMode") == "acceptEdits":
            _risk(perms, "Claude Code", "low", "Edits files without asking (acceptEdits)", f)
        for a in p.get("allow") or []:
            if re.fullmatch(r"(Bash|PowerShell)(\(\s*\*?(:\*)?\s*\))?", str(a).strip()):
                _risk(perms, "Claude Code", "high", "Pre-approved to run ANY shell command: %s" % a, f)
            elif re.match(r"Bash\((curl|wget|rm|sudo|powershell|iwr)", str(a)):
                _risk(perms, "Claude Code", "medium", "Pre-approved risky command: %s" % a, f)
        if c.get("skipDangerousModePermissionPrompt"):
            _risk(perms, "Claude Code", "medium", "Warning for dangerous mode turned off", f)
        if c.get("enableAllProjectMcpServers"):
            _risk(perms, "Claude Code", "medium", "Auto-trusts MCP servers from any project folder", f)
        hooks = {}                                     # command -> events it runs on
        for ev, hs in (c.get("hooks") or {}).items():
            for h in hs if isinstance(hs, list) else []:
                for x in (h.get("hooks") or [h]):
                    if x.get("command"):
                        hooks.setdefault(str(x["command"]), []).append(ev)
        for cmd, evs in hooks.items():
            fx = []
            analyze_text(cmd, fx, f)
            _risk(perms, "Claude Code", "high" if sum(i["points"] for i in fx) >= 30 else "low",
                  "Hook runs automatically (%s): %s" % (", ".join(sorted(set(evs))[:4]) + ("..." if len(set(evs)) > 4 else ""),
                                                       cmd[:160]), f)
    cj = _read_json(J(HOME, ".claude.json")) or {}
    mcp_findings("Claude Code", cj.get("mcpServers"), J(HOME, ".claude.json"), mcp, perms)
    for proj, pc in (cj.get("projects") or {}).items():
        if isinstance(pc, dict):
            mcp_findings("Claude Code (%s)" % os.path.basename(proj.rstrip("\\/")), pc.get("mcpServers"),
                         J(HOME, ".claude.json"), mcp, perms)
    toml = J(HOME, ".codex", "config.toml")
    if os.path.exists(toml):
        try:
            import tomllib
            with open(toml, "rb") as f:
                c = tomllib.load(f)
        except Exception:
            c = {}
        if c.get("approval_policy") == "never":
            _risk(perms, "Codex", "high", "Never asks before running commands (approval_policy = never)", toml)
        if c.get("sandbox_mode") == "danger-full-access":
            _risk(perms, "Codex", "high", "Sandbox off - full access to the PC (danger-full-access)", toml)
        mcp_findings("Codex", c.get("mcp_servers"), toml, mcp, perms)
    for tool, f, key in (("Claude Desktop", J(APPDATA, "Claude", "claude_desktop_config.json"), "mcpServers"),
                         ("Cursor", J(HOME, ".cursor", "mcp.json"), "mcpServers"),
                         ("Windsurf", J(HOME, ".codeium", "windsurf", "mcp_config.json"), "mcpServers"),
                         ("Gemini CLI", J(HOME, ".gemini", "settings.json"), "mcpServers"),
                         ("VS Code", J(APPDATA, "Code", "User", "mcp.json"), "servers"),
                         ("OpenCode", J(CFG, "opencode", "opencode.json"), "mcp")):
        c = _read_json(f)
        if c:
            mcp_findings(tool, c.get(key), f, mcp, perms)
    return perms, mcp


# ---------------------------------------------------------------- module
class AIDefence(Module):
    id = "ai"
    name = "AI Defence"
    summary = ("Finds the AI tools on this PC (Claude, Codex, Cursor, Copilot...), shows what they are allowed to do "
               "and checks every skill, agent and MCP server they load for prompt injection, hidden code and malware.")
    notify_category = "ai"

    def __init__(self, agent):
        super().__init__(agent)
        self.stop_ev, self.wake = threading.Event(), threading.Event()
        self.dir = module_dir("ai")
        try:
            self.state = json.loads((self.dir / "state.json").read_text("utf-8"))
        except (OSError, ValueError):
            self.state = {}
        for k in ("known", "trusted", "disabled"):
            self.state.setdefault(k, {})
        self.inv = self.state.get("inventory") or {"tools": [], "items": [], "perms": [], "mcp": [], "t": 0}
        self.scanning = False

    def _save(self):
        self.state["inventory"] = self.inv
        (self.dir / "state.json").write_text(json.dumps(self.state), "utf-8")

    def _scan_file(self, p):
        try:
            r = self.agent.scan_pool.scan(p, {"heuristic_level": 0, "archives": True}, timeout=60)
            return r.get("result") if r.get("ok") else None
        except Exception:
            return None

    def inventory(self):
        tools, roots = [], []
        for tid, name, marks, clis, sk, ag, ru in TOOLS:
            cli = next((shutil.which(c) for c in clis if shutil.which(c)), None)
            if any(os.path.exists(m) for m in marks) or cli:
                tools.append({"id": tid, "name": name, "cli": cli or ""})
                roots += [(tid, "skill", r) for r in sk] + [(tid, "agent", r) for r in ag] + [(tid, "rule", r) for r in ru]
        roots += [(t, "skill", r) for t, r in plugin_skill_roots()]
        roots += [("chops", "skill", r) for r in chops_paths()]
        found = {}                       # real path -> item (skills linked into several tools appear once)
        for tid, kind, r in roots:
            if kind == "skill":
                for d in find_skills(r, depth=6 if tid in ("pi", "claude_desktop", "openclaw") else 4):
                    found.setdefault(os.path.normcase(os.path.realpath(d)), {"kind": "skill", "path": d, "main": J(d, "SKILL.md"),
                                                                            "tools": set()})["tools"].add(tid)
                if tid == "claude" and r.endswith("agents"):
                    kind = "agent"
            if kind in ("agent", "rule"):
                for f in find_docs(r):
                    found.setdefault(os.path.normcase(os.path.realpath(f)), {"kind": kind, "path": f, "main": f,
                                                                            "tools": set()})["tools"].add(tid)
        items = []
        for key, it in found.items():
            a = analyze_dir(it["path"] if it["kind"] == "skill" else it["main"], it["main"], self._scan_file)
            iid = hashlib.sha1(key.encode()).hexdigest()[:12]
            tr = self.state["trusted"].get(iid)
            items.append(dict(a, id=iid, kind=it["kind"], path=it["path"], tools=sorted(it["tools"]),
                              trusted=bool(tr and tr == a["hash"])))
        items.sort(key=lambda x: (-x["score"] * (not x["trusted"]), x["name"].lower()))
        perms, mcp = permissions()
        names = {t[0]: t[1] for t in TOOLS}
        for t in tools:
            t["items"] = sum(1 for i in items if t["id"] in i["tools"])
        return {"tools": tools, "items": items, "perms": perms, "mcp": mcp, "t": time.time(),
                "names": dict(names, chops="Chops custom path")}

    def scan(self, notify=True):
        if self.scanning:
            return
        self.scanning = True
        try:
            inv = self.inventory()
            first = not self.state["known"]
            for it in inv["items"]:
                old = self.state["known"].get(it["id"])
                self.state["known"][it["id"]] = it["hash"]
                if first or it["trusted"] or not notify:
                    continue
                if old is None or (old != it["hash"] and it["risk"] in ("medium", "high")):
                    sev = "critical" if it["risk"] == "high" else "warning" if it["risk"] == "medium" else "info"
                    title = "%s AI %s: %s" % ("New" if old is None else "Changed", it["kind"], it["name"])
                    msg = "Risk: %s%s" % (it["risk"], " - " + it["findings"][0]["msg"] if it["findings"] else "")
                    self.event("ai", sev, title, it["path"], {"risk": it["risk"], "score": it["score"]})
                    if it["risk"] != "none" or old is None:
                        import actions
                        actions.notify(title, msg, "ai", sev)
            new_perm = {p["msg"] for p in inv["perms"] if p["risk"] == "high"} - set(self.state.get("perm_seen", []))
            if new_perm and notify and not first:
                import actions
                for m in sorted(new_perm)[:3]:
                    self.event("ai", "warning", "AI permission: " + m)
                    actions.notify("Risky AI tool setting", m, "ai", "warning")
            self.state["perm_seen"] = sorted({p["msg"] for p in inv["perms"] if p["risk"] == "high"})
            self.inv = inv
            self._save()
        except Exception:
            log.exception("ai scan")
        finally:
            self.scanning = False

    def _loop(self):
        self.stop_ev.wait(30)
        while not self.stop_ev.is_set():
            self.scan()
            self.wake.clear()
            self.wake.wait(60 * max(5, float(self.cfg().get("scan_every_minutes", 30))))

    def start(self):
        self.stop_ev.clear()
        threading.Thread(target=self._loop, daemon=True, name="ai").start()

    def stop(self):
        self.stop_ev.set()
        self.wake.set()

    def on_settings(self):
        self.wake.set()

    def status(self):
        inv = self.inv
        items = inv.get("items", [])
        risky = [i for i in items if i["risk"] in ("medium", "high") and not i["trusted"]]
        return {"tools": inv.get("tools", []), "items": items, "perms": inv.get("perms", []), "mcp": inv.get("mcp", []),
                "checked": inv.get("t", 0), "scanning": self.scanning, "risky": len(risky),
                "names": inv.get("names", {}), "disabled": list(self.state["disabled"].values()),
                "chops": os.path.exists(CHOPS_EXE)}

    def _item(self, iid):
        it = next((i for i in self.inv.get("items", []) if i["id"] == iid), None)
        if not it:
            raise ValueError("unknown item - scan again")
        return it

    def action(self, name, args):
        args = args or {}
        if name == "scan":
            threading.Thread(target=self.scan, kwargs={"notify": False}, daemon=True).start()
            return {"ok": True}
        if name in ("trust", "untrust"):
            it = self._item(args.get("id"))
            if name == "trust":
                self.state["trusted"][it["id"]] = it["hash"]       # re-checked if its files change
            else:
                self.state["trusted"].pop(it["id"], None)
            it["trusted"] = name == "trust"
            self._save()
            return {"ok": True}
        if name == "disable":                                       # move it out of the AI tool's reach
            it = self._item(args.get("id"))
            dest = self.dir / "disabled" / uuid.uuid4().hex[:10]
            dest.mkdir(parents=True)
            shutil.move(it["path"], str(dest / os.path.basename(it["path"].rstrip("\\/"))))
            self.state["disabled"][dest.name] = {"key": dest.name, "name": it["name"], "path": it["path"],
                                                 "kind": it["kind"], "t": time.time()}
            self.inv["items"] = [i for i in self.inv["items"] if i["id"] != it["id"]]
            self._save()
            self.event("ai", "info", "AI %s disabled: %s" % (it["kind"], it["name"]), it["path"])
            return {"ok": True}
        if name == "restore":
            d = self.state["disabled"].get(args.get("key"))
            if not d:
                raise ValueError("unknown item")
            if os.path.exists(d["path"]):
                raise ValueError("something already exists at " + d["path"])
            src = self.dir / "disabled" / d["key"]
            shutil.move(str(src / os.path.basename(d["path"].rstrip("\\/"))), d["path"])
            shutil.rmtree(str(src), ignore_errors=True)
            del self.state["disabled"][d["key"]]
            self._save()
            threading.Thread(target=self.scan, kwargs={"notify": False}, daemon=True).start()
            return {"ok": True}
        if name == "open_chops":
            if not os.path.exists(CHOPS_EXE):
                raise ValueError("Chops is not installed")
            subprocess.Popen(["explorer.exe", CHOPS_EXE])       # un-elevated, as the user
            return {"ok": True}
        return super().action(name, args)
