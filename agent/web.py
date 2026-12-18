"""Local dashboard + JSON API (127.0.0.1 only)."""
import json
import logging
import os
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import actions
import config
import store
import updater

log = logging.getLogger("web")
INDEX = config.ROOT / "gui" / "index.html"


def check_mb_key(agent, key):
    """Verify an abuse.ch Auth-Key against the MalwareBazaar API, then save it and refresh feeds."""
    import urllib.error
    import urllib.parse
    import urllib.request
    if not key or len(key) > 200:
        return {"ok": False, "error": "empty key"}
    req = urllib.request.Request("https://mb-api.abuse.ch/api/v1/",
                                 data=urllib.parse.urlencode({"query": "get_recent", "selector": "time"}).encode(),
                                 headers={"Auth-Key": key, "User-Agent": "nAV"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            st = json.loads(r.read().decode("utf-8", "replace")).get("query_status", "")
    except urllib.error.HTTPError as e:
        st = "http %d" % e.code
    except Exception as e:
        return {"ok": False, "error": "could not reach abuse.ch: %s" % e}
    if st not in ("ok", "no_results"):
        return {"ok": False, "error": "abuse.ch rejected the key (%s)" % st}
    cfg = config.load()
    cfg["signatures"]["malwarebazaar_auth_key"] = key
    config.save(cfg)
    store.add_event("info", "info", "MalwareBazaar Auth-Key saved", "", "user")
    agent.jobs.run_update()
    web = agent.modules.mods.get("web")
    if web and web.running:
        threading.Thread(target=web._bg_update, daemon=True).start()
    return {"ok": True, "web": bool(web and web.running)}


def make_handler(agent):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def js(self, obj, code=200):
            b = json.dumps(obj, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            path, _, qs = self.path.partition("?")
            q = dict(p.split("=", 1) for p in qs.split("&") if "=" in p)
            if path in ("/", "/index.html", "/alert.html", "/toast.html"):
                b = (INDEX if path in ("/", "/index.html") else INDEX.with_name(path[1:])).read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            elif path in ("/nav.png", "/nav.ico", "/favicon.ico"):
                f = config.ROOT / "gui" / ("nav.png" if path == "/nav.png" else "nav.ico")
                b = f.read_bytes() if f.exists() else b""
                self.send_response(200 if b else 404)
                self.send_header("Content-Type", "image/png" if path == "/nav.png" else "image/x-icon")
                self.send_header("Content-Length", str(len(b)))
                self.send_header("Cache-Control", "max-age=86400")
                self.end_headers()
                self.wfile.write(b)
            elif path == "/api/state":
                self.js(agent.state())
            elif path == "/api/events":
                kinds = q.get("kinds")
                self.js(store.events(int(q.get("limit", 200)), kinds.split(",") if kinds else None,
                                     float(q.get("since", 0))))
            elif path == "/api/scans":
                self.js(store.scans(100))
            elif path.startswith("/api/scan/"):
                r = store.scan(path.rsplit("/", 1)[-1])
                self.js(r or {"error": "not found"}, 200 if r else 404)
            elif path == "/api/quarantine":
                self.js(actions.quarantine_list())
            elif path == "/api/quarantine/fp":
                import fpdb               # which quarantined files now look like false positives
                out = {}
                for e in actions.quarantine_list()[:60]:
                    if fpdb.rule_suppressed(e.get("malware_name")):
                        out[e["id"]] = "rule is on the false-positive list"
                    elif not str(e.get("malware_name", "")).startswith(("EICAR", "Akeso_SelfTest")) and                             fpdb.known_good(e.get("sha256"), timeout=2):
                        out[e["id"]] = "known legitimate software (NSRL)"
                self.js(out)
            elif path == "/api/allowlist":
                self.js(store.allowlist())
            elif path == "/api/exclusions":
                import exclusions
                self.js(exclusions.listing())
            elif path == "/api/config":
                self.js(config.load())
            elif path == "/api/counters":
                self.js(store.counters(int(q.get("days", 30))))
            elif path == "/api/update":
                self.js(agent.jobs.update_state)
            elif path == "/api/app/update":
                self.js(agent.appupdate.status())
            elif path == "/api/level":
                import levels
                self.js(levels.describe())
            elif path == "/api/modules":
                self.js(agent.modules.list())
            elif path == "/api/notifications":
                self.js(store.notifications(int(q.get("limit", 50))))
            elif path.startswith("/api/modules/"):
                self.js(agent.modules.get(path.rsplit("/", 1)[-1]).info())
            elif path == "/mcp":
                self.js({"error": "POST only"}, 405)
            else:
                self.js({"error": "not found"}, 404)

        def do_POST(self):
            if self.path == "/mcp":                # SOC Analyst's tools: one-time token instead of X-Akeso
                try:
                    code, out = agent.modules.get("soc").mcp(self.headers.get("Authorization"), self.body())
                except Exception as e:
                    code, out = 400, {"error": str(e)}
                if out is not None:
                    return self.js(out, code)
                self.send_response(code)
                self.send_header("Content-Length", "0")
                return self.end_headers()
            # custom header => browsers must preflight cross-origin requests, which we never approve
            if self.headers.get("X-Akeso") != "1":
                return self.js({"error": "forbidden"}, 403)
            path = self.path
            try:
                b = self.body()
                if path == "/api/scan":
                    kind = b.get("kind", "manual")
                    paths = [b["path"].strip().strip('"')] if b.get("path") else None
                    self.js(agent.jobs.start_scan(kind, paths, b.get("options")))
                elif path == "/api/scan/stop":
                    agent.jobs.stop_scan()
                    self.js({"ok": True})
                elif path == "/api/scan/delete":
                    store.delete_scan(b["id"])
                    self.js({"ok": True})
                elif path == "/api/update":
                    self.js({"started": agent.jobs.run_update()})
                elif path == "/api/app/update":
                    if b.get("action") == "install":
                        threading.Thread(target=agent.appupdate.install, daemon=True).start()
                        self.js({"ok": True})
                    else:
                        self.js(agent.appupdate.check_now())
                elif path == "/api/realtime":
                    if b.get("pause"):
                        agent.rt.pause(int(b["pause"]))
                    elif b.get("enabled") is True:
                        agent.rt.paused_until = 0
                        agent.modules.set_enabled("realtime", True)
                    elif b.get("enabled") is False:
                        agent.modules.set_enabled("realtime", False)
                    self.js({"ok": True})
                elif path == "/api/notifications/read":
                    store.mark_notifications_read(b.get("id"))
                    self.js({"ok": True})
                elif path == "/api/notifications/clear":
                    store.clear_notifications()
                    self.js({"ok": True})
                elif path == "/api/app/open":
                    agent.open_app()
                    self.js({"ok": True})
                elif path.startswith("/api/modules/"):
                    # /api/modules/<id>/enable  {on}  |  /settings {..}  |  /action {name, args}
                    _, _, _, mid, op = path.split("/", 4)
                    if op == "enable":
                        self.js(agent.modules.set_enabled(mid, bool(b.get("on"))))
                    elif op == "settings":
                        self.js(agent.modules.update_settings(mid, b))
                    elif op == "action":
                        self.js(agent.modules.action(mid, b.get("name", ""), b.get("args")))
                    else:
                        self.js({"error": "not found"}, 404)
                elif path == "/api/quarantine/restore":
                    ok, entry = actions.quarantine_restore(b["id"])
                    if ok:
                        agent.reload_engine()
                        store.add_event("restored", "info", "Restored from quarantine (and allowed)",
                                        entry["original_path"] if entry else "", "user")
                    self.js({"ok": ok})
                elif path == "/api/quarantine/false_positive":
                    # {id, action: restore|delete, disable_rule}: the file is safe - never flag it again
                    import fpdb
                    e = next((x for x in actions.quarantine_list() if x["id"] == b["id"]), None)
                    if not e:
                        raise RuntimeError("not in quarantine any more")
                    if b.get("action") == "delete":
                        ok = actions.quarantine_delete(e["id"])
                        if ok:
                            store.allow_add(e["sha256"], e["original_path"], "false positive (deleted)")
                    else:
                        ok, _ = actions.quarantine_restore(e["id"])         # restore also allows the hash
                    if ok and b.get("disable_rule") and str(e.get("signature_id", "")).startswith(("yara", "heur")):
                        fpdb.disable_rule(e["malware_name"])
                    if ok:
                        agent.reload_engine()
                        store.add_event("info", "info", "False positive: %s (%s)" % (
                            e["malware_name"], "restored" if b.get("action") != "delete" else "deleted") +
                            (", rule turned off" if b.get("disable_rule") else ""), e["original_path"], "user")
                    self.js({"ok": ok})
                elif path == "/api/quarantine/delete":
                    ok = actions.quarantine_delete(b["id"])
                    if ok:
                        store.add_event("deleted", "info", "Deleted from quarantine", b["id"], "user")
                    self.js({"ok": ok})
                elif path == "/api/quarantine/file":
                    rc, vid, removed = actions.quarantine(b["path"], b.get("name", "Manual"), "manual")
                    if rc == 0:
                        store.add_event("threat", "critical", "Manually quarantined: " + b.get("name", ""), b["path"],
                                        "user", {"vault_id": vid, "action": "quarantined"})
                    self.js({"ok": rc == 0, "id": vid, "removed": removed})
                elif path == "/api/allow":
                    sha = b.get("sha256") or actions.sha256_file(b["path"])
                    store.allow_add(sha, b.get("path", ""), b.get("note", "allowed by user"))
                    agent.reload_engine()
                    store.add_event("info", "info", "File allowed", b.get("path", sha), "user")
                    self.js({"ok": True, "sha256": sha})
                elif path == "/api/fp/rule":
                    import fpdb
                    fpdb.disable_rule((b.get("name") or "").strip())
                    store.add_event("info", "info", "Rule disabled as false positive", b.get("name", ""), "user")
                    self.js({"ok": True})
                elif path == "/api/allow/remove":
                    store.allow_remove(b["sha256"])
                    agent.reload_engine()
                    self.js({"ok": True})
                elif path == "/api/config":
                    cfg = config.load()
                    for section, vals in b.items():
                        if isinstance(vals, dict) and section in cfg:
                            cfg[section].update(vals)
                    config.save(cfg)
                    saved = config.load()
                    bad = [s + "." + k for s, vals in b.items() if isinstance(vals, dict) and s in saved
                           for k, v in vals.items() if saved[s].get(k) != v]
                    agent.apply_config_async()          # restarting watchers can take a while
                    store.add_event("info", "info", "Settings changed", ", ".join(sorted(b)), "user")
                    self.js(dict(saved, _ok=not bad, _unsaved=bad))
                elif path == "/api/mbkey":
                    self.js(check_mb_key(agent, (b.get("key") or "").strip()))
                elif path == "/api/exclusions":             # {action: add|remove|pick, value, scope, note, force, id, kind}
                    import exclusions
                    a = b.get("action")
                    try:
                        if a == "add":
                            r = exclusions.add(b.get("value", ""), b.get("scope", "all"), b.get("note", ""), bool(b.get("force")))
                        elif a == "remove":
                            r = exclusions.remove(b.get("id", ""))
                        elif a == "pick":
                            r = {"ok": True, "path": exclusions.pick(b.get("kind", "folder"))}
                        else:
                            raise ValueError("unknown action")
                    except ValueError as e:
                        r = {"ok": False, "error": str(e)}
                    if r.get("ok") and a in ("add", "remove"):
                        agent.rt.recent.clear()
                        if agent.driver:
                            agent.driver.cache.clear()
                    self.js(r)
                elif path == "/api/vtkey":
                    import reputation
                    reputation.set_key(b.get("key"))
                    self.js({"ok": True})
                elif path == "/api/reputation":               # the user asks about one file: {path} or {sha256}
                    import reputation
                    sha = b.get("sha256") or actions.sha256_file(b.get("path", ""))
                    self.js(dict(reputation.lookup(sha, wait=10), sha256=sha))
                elif path == "/api/level":
                    import levels
                    self.js(levels.apply(agent, b.get("level", "")))
                elif path == "/api/reveal":
                    p = b.get("path", "")
                    target = p if os.path.exists(p) else os.path.dirname(p)
                    if not os.path.exists(target):
                        raise RuntimeError("Path no longer exists")
                    subprocess.Popen(["explorer", "/select,", os.path.normpath(p)] if os.path.isfile(p)
                                     else ["explorer", os.path.normpath(target)])
                    self.js({"ok": True})
                else:
                    self.js({"error": "not found"}, 404)
            except Exception as e:
                log.exception("api %s", path)
                self.js({"error": str(e)}, 400)
    return H


def serve(agent, port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(agent))
    threading.Thread(target=srv.serve_forever, daemon=True, name="web").start()
    log.info("dashboard on http://127.0.0.1:%d", port)
    return srv
