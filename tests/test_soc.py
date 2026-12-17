"""SOC Analyst self-check (no Claude call, changes nothing):  python tests/test_soc.py"""
import json
import os
import sys
import tempfile
import threading
import time
import types

os.environ["AKAV_DATA"] = tempfile.mkdtemp()
os.environ["ANTHROPIC_API_KEY"] = "must-not-be-used"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
import actions  # noqa: E402
import config  # noqa: E402
import deelevate  # noqa: E402
import store  # noqa: E402
from modules import soc, soctools  # noqa: E402

# the child runs at medium integrity or lower, without the admin group, and its output comes back
d = config.DATA_DIR
w = os.path.join(os.environ["SystemRoot"], "System32", "whoami.exe")
assert deelevate.wait(deelevate.spawn([w, "/groups"], soc.claude_env(), d, stdout=d / "o"), 20) == 0
groups = (d / "o").read_text("utf-8", "replace")
assert "S-1-16-8192" in groups and "S-1-16-12288" not in groups, groups
for line in groups.splitlines():
    assert "S-1-5-32-544" not in line or "deny only" in line.lower(), line
assert "ANTHROPIC_API_KEY" not in soc.claude_env()
p = deelevate.spawn([os.path.join(os.environ["SystemRoot"], "System32", "ping.exe"), "-n", "30", "127.0.0.1"],
                    soc.claude_env(), d)
assert deelevate.wait(p, 1) is None, "a hung program is stopped"

# secrets never leave; hostile paths are refused
r = soctools.redact('x.exe --password hunter2 --api-key=abc123 "token": "zzz" sk-ant-abcdefghijk https://u:pw@h/ -H "Authorization: Bearer qqq"')
for s in ("hunter2", "abc123", "zzz", "abcdefghijk", ":pw@", "qqq"):
    assert s not in r, (s, r)
for bad in (r"\\evil\share\a.exe", "//evil/a.exe", "a.exe", r"C:\a.txt:stream", r"\\?\C:\a", ""):
    try:
        soctools.local_path(bad)
        raise SystemExit("accepted " + bad)
    except ValueError:
        pass
assert soctools.local_path("C:/Windows/System32/whoami.exe") == r"C:\Windows\System32\whoami.exe"

agent = types.SimpleNamespace(port=1, admin=False, reload_engine=lambda: None, modules=types.SimpleNamespace(mods={}),
                              jobs=types.SimpleNamespace(progress=lambda: None))
m = soc.SocAnalyst(agent)

# MCP: only during a run, only with its token
assert m.mcp("Bearer ", {"id": 1, "method": "tools/list"})[0] == 401
m.token, m.current = "tok", {"steps": []}
assert m.mcp("Bearer nope", {"id": 1, "method": "tools/list"})[0] == 401
code, rep = m.mcp("Bearer tok", {"id": 1, "method": "tools/list"})
assert code == 200 and len(rep["result"]["tools"]) == len(soctools.TOOLS)
assert m.mcp("Bearer tok", {"method": "notifications/initialized"}) == (202, None)
rep = m.mcp("Bearer tok", {"id": 2, "method": "tools/call", "params": {"name": "file_info", "arguments": {"path": r"\\e\s"}}})[1]
assert rep["result"]["isError"]
rep = m.mcp("Bearer tok", {"id": 3, "method": "tools/call", "params": {"name": "file_info", "arguments": {"path": w}}})[1]
assert json.loads(rep["result"]["content"][0]["text"])["signature_status"] == "Valid"
m.token, m.current = "", None

# a reported file is only acted on when it is still the same file; Windows files never
f = d / "sample.exe"
f.write_bytes(b"MZ one")
base = {"title": "t", "verdict": "malicious", "severity": "low", "confidence": 1, "evidence": "", "next_step": "", "event_ids": []}
m._record({"id": "r"}, [dict(base, action="quarantine", path=str(f)), dict(base, title="sys", action="quarantine", path=w),
                        dict(base, title="gone", action="allow", path=r"C:\no\such.exe")])
by = {x["title"]: x for x in m.state["findings"]}
assert by["gone"]["action"] == "none" and len(by["t"]["sha256"]) == 64
f.write_bytes(b"MZ two")
quarantined = []
actions.quarantine = lambda *a: quarantined.append(a) or (0, "v", True)
for t in ("t", "sys"):
    try:
        m.action("apply", {"id": by[t]["id"]})
        raise SystemExit("applied " + t)
    except RuntimeError:
        pass
assert not quarantined and by["t"]["status"] == "open"

# earlier findings go into the next prompt, closed ones don't
m.state["findings"].append(dict(by["t"], id="c", title="old closed", status="closed"))
assert '"sys"' in m._known() and "old closed" not in m._known()

# a hostile file name can't break out of a PowerShell string
from modules import ps, psq, socfix  # noqa: E402
for c in ["'"] + [chr(x) for x in (0x2018, 0x2019, 0x201A, 0x201B)]:
    s = "a" + c + "; Write-Output PWNED; " + c + "b"
    assert ps("(%s).Length" % psq(s)).strip() == str(len(s)), hex(ord(c))

# fixes: only real targets, never Windows' or nAV's own, described by nAV and not by the model
for typ, target in (("disable_task", r"\Microsoft\Windows\Defrag\ScheduledDefrag"), ("disable_task", "nAV Agent"), ("disable_task", "*"),
                    ("disable_task", "no such task"), ("disable_service", "EventLog"), ("disable_service", "no such"), ("disable_service", "disk"), ("disable_service", "nAVFlt"),
                    ("enable_module", "nope"), ("format_disk", "C:"), ("disable_service", None)):
    assert socfix.prepare(agent, typ, target) is None, (typ, target)
TASK = "SocFixSelfTest"
ps("Register-ScheduledTask -TaskName %s -Action (New-ScheduledTaskAction -Execute notepad.exe) -Force | Out-Null" % TASK)
try:
    m._record({"id": "r2"}, [dict(base, title="task", action="manual", path="", ref="", fixes=[
        {"type": "disable_task", "target": TASK}, {"type": "disable_task", "target": "\\" + TASK}, {"type": "disable_service", "target": "EventLog"}])])
    f2 = next(x for x in m.state["findings"] if x["title"] == "task")
    assert len(f2["fixes"]) == 1 and "notepad.exe" in f2["fixes"][0]["detail"], f2["fixes"]
    state = lambda: ps("(Get-ScheduledTask -TaskName %s).State" % TASK).strip()

    def settle():
        for _ in range(60):
            time.sleep(0.5)
            if f2["fixes"][0]["state"] != "working" and not any(t.name == "soc-fix" for t in threading.enumerate()):
                return
    m.action("fix", {"id": f2["id"]})
    settle()
    assert f2["status"] == "fixed" and state() == "Disabled", f2
    m.action("undo", {"id": f2["id"], "n": 0})
    settle()
    assert f2["status"] == "open" and state() == "Ready", f2
    ps("Set-ScheduledTask -TaskName %s -Action (New-ScheduledTaskAction -Execute calc.exe) | Out-Null" % TASK)
    m.action("fix", {"id": f2["id"], "n": 0})
    settle()
    assert f2["fixes"][0]["state"] == "failed" and state() == "Ready", "the task changed: not what the user agreed to"
finally:
    ps("Unregister-ScheduledTask -TaskName %s -Confirm:$false" % TASK)

# the same alert on the same file is investigated once
store.add_event("alert", "warning", "Heuristic.X", str(f), "scan:quick", {})
store.add_event("alert", "warning", "Heuristic.X", str(f), "scan:quick", {})
text, last, keys, _ = m._new_events()
assert len(keys) == 1 and json.loads(text)[0]["times_seen"] == 2
m._run = lambda *a: {"ok": False}
m._triage("schedule")
assert m._new_events(), "events are kept when the investigation failed"
m._run = lambda *a: {"ok": True}
m._triage("schedule")
store.add_event("alert", "warning", "Heuristic.X", str(f), "scan:quick", {})
assert not m._new_events()[2], "already settled"
f.write_bytes(b"MZ three")
assert m._new_events()[2], "a changed file is a new question"
print("ok")
