"""Fixes the SOC Analyst may propose. Claude only names a type and a target; everything else is decided here:

  check(agent, target) -> what exactly would happen, read from the live system (this is what the user sees and clicks);
                          raises when the target doesn't exist or must not be touched
  do(agent, target)    -> carries it out, verifies it, returns what undo needs
  undo(agent, target, token)

Nothing here deletes anything or runs text written by the model, and nothing can weaken nAV's protection.
"""
import os
import re
import subprocess
import time

import psutil

from . import ps, ps_json, psq, run

WIN = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep
OWN = re.compile(r"(?i)^(nav agent|nav update|nav|navflt|akesoav( agent)?|wireguard(manager|tunnel\$.*)?)$")   # exact: malware picks its names
REMOTE = {"sshd", "remoteregistry"}              # Windows services that are safe to turn off


def _mod(agent, mid):
    m = agent.modules.mods.get(mid)
    if not (m and m.running):
        raise ValueError("the %s module is off" % (m.name if m else mid))
    return m


# ---- scheduled tasks
def _task(target):
    target = "\\" + str(target).strip().lstrip("\\")
    path, _, name = target.rpartition("\\")
    path += "\\"
    if path.lower().startswith("\\microsoft\\") or (path == "\\" and OWN.match(name)) or set(target) & set("*?[]"):
        raise ValueError("this task can't be changed from here")
    rows = ps_json("Get-ScheduledTask -TaskPath %s -TaskName %s -ErrorAction SilentlyContinue | ForEach-Object { "
                   "[pscustomobject]@{ state=[string]$_.State; "
                   "run=(($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' ; ') } }"
                   % (psq(path), psq(name)))
    if len(rows) != 1:
        raise ValueError("no such scheduled task")
    return target, path, name, rows[0]


def task_check(agent, target):
    target, _, _, r = _task(target)
    if r["state"] == "Disabled":
        raise ValueError("already disabled")
    return target, "Disable the scheduled task " + target, "It runs: " + (r["run"] or "?").strip()


def _task_set(target, verb, want_disabled):
    target, path, name, _ = _task(target)
    ps("%s-ScheduledTask -TaskPath %s -TaskName %s | Out-Null" % (verb, psq(path), psq(name)))
    if (_task(target)[3]["state"] == "Disabled") != want_disabled:
        raise RuntimeError("Windows did not change the task")
    return True


# ---- services
def _service(target):
    try:
        s = psutil.win_service_get(str(target).strip()).as_dict()
    except psutil.Error:
        raise ValueError("no such service")
    b = os.path.normcase(os.path.expandvars((s["binpath"] or "").strip().lstrip('"')))
    b = b[4:] if b.startswith("\\??\\") else b
    if s["name"].lower() not in REMOTE and (not b or OWN.match(s["name"]) or
                                            b.startswith((WIN, "\\systemroot", "system32"))):
        raise ValueError("Windows and nAV services can't be changed from here")
    if b.rstrip('"').endswith(".sys") and (s["status"] != "stopped" or s["start_type"] == "unknown"):
        raise ValueError("a driver that is running or needed at startup can't be turned off from here")
    return s


def service_check(agent, target):
    s = _service(target)
    if s["start_type"] == "disabled":
        raise ValueError("already disabled")
    return s["name"], "Stop and disable the service " + s["display_name"], "%s, start: %s, runs: %s" % (
        s["name"], s["start_type"], s["binpath"])


def service_do(agent, target):
    s = _service(target)
    run(["sc.exe", "config", s["name"], "start=", "disabled"], check=True)
    if s["status"] != "stopped":
        run(["sc.exe", "stop", s["name"]])
    if _service(target)["start_type"] != "disabled":
        raise RuntimeError("Windows did not change the service")
    return {"start": s["start_type"], "running": s["status"] == "running"}


def service_undo(agent, target, token):
    s = _service(target)
    run(["sc.exe", "config", s["name"], "start=", "auto" if token["start"] == "automatic" else "demand"], check=True)
    if token["running"]:
        run(["sc.exe", "start", s["name"]])


# ---- startup programs
def startup_check(agent, target):
    e = next((x for x in _mod(agent, "registry").status()["startup"] if x["loc"] == target), None)
    if not e:
        raise ValueError("no such startup entry")
    if OWN.match(e["name"]):
        raise ValueError("this is part of nAV")
    return target, "Stop %s from starting with Windows" % e["name"], "It runs: " + e["command"]


def startup_do(agent, target):
    m = _mod(agent, "registry")
    m.action("remove_startup", {"loc": target})
    return next(c["id"] for c in m.state["changes"] if c["loc"] == target and c["action"] == "removed-by-you")


# ---- nAV modules, firewall, updates, AI items
def module_check(agent, target):
    m = agent.modules.mods.get(str(target))
    if not m or m.id in ("vpn", "soc"):
        raise ValueError("no such protection module")
    if m.enabled():
        raise ValueError("already on")
    return m.id, "Turn on %s" % m.name, m.summary


def module_do(agent, target):
    m = agent.modules.mods[target]
    agent.modules.set_enabled(target, True)
    for _ in range(60):
        time.sleep(0.5)
        if m.running:
            return True
        if m.error:
            break
    raise RuntimeError(m.error or "the module is still starting")


def fw_check(agent, target):
    f = next((x for x in _mod(agent, "firewall").safety if x.get("fix") and x["fix"] == target), None)
    if not f:
        raise ValueError("no such firewall problem")
    return target, "Fix the firewall: " + f["title"], f["detail"]


def rule_check(agent, target):
    r = _mod(agent, "firewall")._rule(target)
    if not (r["enabled"] and r["dir"] == "in" and r["action"] == "allow" and r["store"] == "local"):
        raise ValueError("only active rules that let the network in can be turned off")
    return target, "Turn off the firewall rule " + r["name"], "It lets the network in: %s port %s, networks: %s%s" % (
        r["protocol"], r["lport"], r["profiles"], ", " + r["app"] if r["app"] else "")


def _app(agent, target):
    m = _mod(agent, "patch")
    r = next((x for x in m.rows() if x["name"] == target and x["winget_id"]), None)
    if not r:
        raise ValueError("nAV can't update this program by itself")
    return m, r


def app_check(agent, target):
    _, r = _app(agent, target)
    return target, "Update %s to %s" % (r["name"], r["update"]), "Installed: %s. Uses winget (%s)." % (
        r["version"], r["winget_id"])


def app_do(agent, target):
    m, r = _app(agent, target)
    j = m._update(r["winget_id"], r["name"])
    m._refresh_after_update()
    if j["state"] != "done":
        raise RuntimeError("the update failed: " + (j["output"][-160:] or "unknown reason"))


def ai_check(agent, target):
    i = _mod(agent, "ai")._item(target)
    return target, "Disable the AI %s %s" % (i["kind"], i["name"]), "It is moved out of the AI tool's folder: " + i["path"]


def ai_do(agent, target):
    m = _mod(agent, "ai")
    m.action("disable", {"id": target})
    return max(m.state["disabled"].values(), key=lambda d: d["t"])["key"]


FIXES = {                                        # type: (check, do, undo or None)
    "disable_task": (task_check, lambda a, t: _task_set(t, "Disable", True), lambda a, t, k: _task_set(t, "Enable", False)),
    "disable_service": (service_check, service_do, service_undo),
    "remove_startup": (startup_check, startup_do, lambda a, t, k: _mod(a, "registry").action("revert", {"id": k})),
    "enable_module": (module_check, module_do, lambda a, t, k: a.modules.set_enabled(t, False)),
    "firewall_fix": (fw_check, lambda a, t: _mod(a, "firewall").action("fix", {"id": t}), None),
    "disable_firewall_rule": (rule_check, lambda a, t: _mod(a, "firewall").action("rule_disable", {"id": t}),
                              lambda a, t, k: _mod(a, "firewall").action("rule_enable", {"id": t})),
    "update_app": (app_check, app_do, None),
    "disable_ai_item": (ai_check, ai_do, lambda a, t, k: _mod(a, "ai").action("restore", {"key": k})),
}
GUIDE = """Fixes nAV can carry out after the owner clicks (fixes[].type and the exact target):
- disable_task: full task name as listed by persistence, e.g. \\Folder\\Name. disable_service: name of a service or a driver that isn't running.
- remove_startup: the registry entry's "where" value. enable_module: module id from protection_status.
- firewall_fix: the "fix" value of a firewall safety check. disable_firewall_rule: id of an inbound allow rule.
- update_app: exact program name from vulnerable_software. disable_ai_item: item id from ai_tools."""


def prepare(agent, typ, target):
    """A proposed fix with nAV's own description of it, or None when it isn't possible."""
    try:
        t, label, detail = FIXES[typ][0](agent, target)
    except (KeyError, ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        return None
    return {"type": typ, "target": t, "label": label, "detail": str(detail)[:500], "state": "proposed",
            "can_undo": FIXES[typ][2] is not None}


def apply(agent, f):
    """The user clicked: it must still be the very thing that was described to them."""
    now = prepare(agent, f["type"], f["target"])
    if not now or (now["label"], now["detail"]) != (f["label"], f["detail"]):
        raise RuntimeError("this changed since it was investigated - run the analyst again")
    f["token"] = FIXES[f["type"]][1](agent, f["target"])
    f.update(state="done", t=time.time(), error="")


def undo(agent, f):
    if f["state"] != "done" or not f["can_undo"]:
        raise RuntimeError("this can't be undone from here")
    tracker = agent.modules.mods.get("changes")
    if tracker:
        tracker.mine(f["type"], f["target"])
    FIXES[f["type"]][2](agent, f["target"], f.get("token"))
    f.update(state="undone", t=time.time())
