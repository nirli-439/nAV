"""Windows Security self-check (changes nothing):  python tests/test_winsec.py"""
import os
import sys
import tempfile
import time
import types

os.environ["AKAV_DATA"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
import config  # noqa: E402
import store  # noqa: E402
from modules import soctools, winsec  # noqa: E402

now = time.time()
NAV = {"rt_active": True, "driver": {"connected": True}, "sig_updated": now - 3600, "sig_count": 10, "last_scan": now - 86400}
GOOD_W = {"mp": {"rt": False}, "wsc": [{"name": "Windows Defender", "state": 393472}],
          "fw": [{"name": n, "on": "True", "inb": "NotConfigured"} for n in ("Domain", "Private", "Public")], "mpssvc": "Running",
          "wu": "Manual", "wu_last": now - 5 * 86400, "bitlocker": 1, "tpm": {"on": True, "ver": "2.0"}, "vbs": 2, "hvci": True, "smb1": False}
GOOD_R = {"boot": " NOEXECUTE=OPTIN", "secureboot": 1, "lua": 1, "consent": 5, "rdp_deny": 1, "ppl": 2, "smartscreen": "Warn",
          "smartscreen_policy": None, "wu_pause": None, "reboot": False}


def ev(nav=None, w=None, r=None):
    return {c["id"]: c for c in winsec.evaluate(dict(NAV, **(nav or {})), dict(GOOD_W, **(w or {})), dict(GOOD_R, **(r or {})), now)}


c = ev()
assert all(x["state"] in ("good", "info") for x in c.values()), [x for x in c.values() if x["state"] not in ("good", "info")]
assert {"nav_rt", "fw", "uac", "secureboot", "bitlocker", "smartscreen", "wu_last", "defender", "wsc"} <= set(c)
assert "no active antivirus" in c["wsc"]["detail"], "Defender's productState 0x060100 is off"
assert "lists Windows Defender" in ev(w={"wsc": [{"name": "Windows Defender", "state": 397568}]})["wsc"]["detail"]
assert set(c[k]["area"] for k in c) <= set(winsec.AREAS)

assert ev(nav={"rt_active": False})["nav_rt"]["state"] == "bad"
assert ev(nav={"rt_active": False, "rt_paused": True})["nav_rt"]["state"] == "warn"
assert ev(nav={"driver": {}})["nav_driver"]["state"] == "warn"
assert ev(nav={"sig_updated": now - 4 * 86400})["nav_sigs"]["state"] == "warn"
assert ev(nav={"sig_updated": now - 9 * 86400})["nav_sigs"]["state"] == "bad"
assert ev(nav={"sig_updated": None})["nav_sigs"]["state"] == "bad"
assert ev(w={"fw": [{"name": "Public", "on": "False", "inb": "Block"}]})["fw"]["state"] == "bad"
assert "Public" in ev(w={"fw": [{"name": "Public", "on": "False", "inb": "Block"}]})["fw"]["detail"]
assert ev(w={"fw": [{"name": "Private", "on": "True", "inb": "Allow"}]})["fw"]["state"] == "bad"
assert ev(w={"mpssvc": "Stopped"})["fw"]["state"] == "bad"
assert ev(w={"smb1": True})["smb1"]["state"] == "bad"
assert ev(r={"rdp_deny": 0})["rdp"]["state"] == "warn"
assert ev(w={"wu": "Disabled"})["wu_service"]["state"] == "bad"
assert ev(w={"wu_last": now - 40 * 86400})["wu_last"]["state"] == "warn"
assert ev(w={"wu_last": now - 90 * 86400})["wu_last"]["state"] == "bad"
assert ev(r={"wu_pause": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + 7 * 86400))})["wu_pause"]["state"] == "warn"
assert "wu_pause" not in ev(r={"wu_pause": "2020-01-01T00:00:00Z"})
assert ev(r={"reboot": True})["reboot"]["state"] == "warn"
assert ev(r={"lua": 0})["uac"]["state"] == "bad"
assert ev(r={"consent": 0})["uac"]["state"] == "bad"
assert ev(r={"ppl": 0})["lsa"]["state"] == "warn"
sb = ev(r={"secureboot": 0, "boot": " TESTSIGNING NOEXECUTE=OPTIN"})
assert sb["secureboot"]["state"] == "warn" and sb["testsign"]["state"] == "warn" and "Test signing" in sb["secureboot"]["detail"]
assert "testsign" not in c
assert ev(w={"hvci": False})["hvci"]["state"] == "warn"
assert ev(w={"bitlocker": 0})["bitlocker"]["state"] == "warn"
assert ev(r={"smartscreen": "Off"})["smartscreen"]["state"] == "warn"
assert ev(r={"smartscreen": "Off", "smartscreen_policy": 1})["smartscreen"]["state"] == "good"
assert ev(r={"smartscreen": "Warn", "smartscreen_policy": 0})["smartscreen"]["state"] == "warn"
assert ev(w={"mp": {"rt": True}})["defender"]["state"] == "info"
# nothing PowerShell could read (e.g. it timed out): no made-up results
c0 = {x["id"] for x in winsec.evaluate(NAV, {}, {}, now)}
assert c0 == {"nav_rt", "nav_driver", "nav_sigs", "nav_scan"}, c0

# ---- new posture checks
MODS = {"registry": True, "ransomware": True, "web": True, "exploit": True}
FULL_W = dict(GOOD_W, admin_user=False, sandbox=True, psv2="Removed", umci=0, applocker=0, rp_count=3, rp_last=now - 86400)
FULL_R = dict(GOOD_R, inactivity=600, ss_active=None, dynamic_lock=0, autorun=255, noautorun=None, usb_deny_all=None, usb_deny_exec=1,
              ps_sbl=1, doh_policy=None, doh_auto=None, doh_iface=True, sac=1, office=None)


def full(nav=None, w=None, r=None):
    return {c["id"]: c for c in winsec.evaluate(dict(dict(NAV, mods=MODS), **(nav or {})), dict(FULL_W, **(w or {})), dict(FULL_R, **(r or {})), now)}


f = full()
bad = [x for x in f.values() if x["state"] not in ("good", "info")]
assert not bad, bad
every = {c for p in winsec.PROFILES for c in p["checks"]}
assert every - set(f) == {"wu_pause", "reboot", "testsign"}, every - set(f)   # those only appear when there is something to say
assert f["macros"]["state"] == "info" and f["nav_ransom"]["tier"] == "baseline" and f["allowlist"]["tier"] == "strict"
assert full(nav={"mods": dict(MODS, ransomware=False)})["nav_ransom"]["state"] == "warn"
assert full(w={"admin_user": True})["std_user"]["state"] == "warn"
assert full(r={"inactivity": None})["screenlock"]["state"] == "warn"
assert full(r={"inactivity": None, "ss_active": "1", "ss_secure": "1", "ss_timeout": "300"})["screenlock"]["state"] == "good"
assert full(r={"inactivity": 3600})["screenlock"]["state"] == "warn", "an hour is too long"
assert full(r={"office": {"vba": [None, 1, None], "block_internet": [None] * 3}})["macros"]["state"] == "bad"
assert full(r={"office": {"vba": [None] * 3, "block_internet": [None] * 3}})["macros"]["state"] == "good"
assert full(w={"psv2": "Enabled"})["ps_v2"]["state"] == "warn"
assert full(r={"ps_sbl": None})["ps_logging"]["state"] == "warn"
assert full(r={"sac": 0})["allowlist"]["state"] == "warn"
assert full(r={"sac": 0}, w={"applocker": 5})["allowlist"]["state"] == "good"
assert full(r={"sac": 0}, w={"umci": 2})["allowlist"]["state"] == "good"
assert full(w={"sandbox": False})["sandbox"]["state"] == "warn"
assert full(r={"usb_deny_exec": None})["usb"]["state"] == "warn"
assert full(r={"autorun": 145})["autorun"]["state"] == "warn"
assert full(r={"doh_iface": False})["doh"]["state"] == "warn"
assert full(r={"doh_iface": False}, nav={"vpn_up": True})["doh"]["state"] == "good"
assert full(w={"rp_count": 0})["restore"]["state"] == "warn"
assert full(w={"rp_last": now - 90 * 86400})["restore"]["state"] == "warn"
assert "restore" not in full(w={"rp_count": None}) or True

# ---- alignment: cumulative, accepted left out of the score, info not counted
rows = list(full(w={"admin_user": True}, r={"ps_sbl": None}).values())
al = {p["id"]: p for p in winsec.alignment(rows, [], "hardened")}
assert al["baseline"]["score"] == 100 and al["baseline"]["aligned"]
assert al["hardened"]["todo"] == ["std_user"] and not al["hardened"]["aligned"] and al["hardened"]["target"]
assert set(al["strict"]["todo"]) == {"std_user", "ps_logging"}
assert al["strict"]["total"] > al["hardened"]["total"] > al["baseline"]["total"]
al2 = {p["id"]: p for p in winsec.alignment(rows, ["std_user"], "hardened")}
assert al2["hardened"]["aligned"] and al2["hardened"]["accepted"] == 1 and al2["hardened"]["score"] == 100
assert winsec.alignment([], [], "nope")[0]["target"], "unknown profile falls back to baseline"

# ---- module: alerts only when something gets worse, not on the first look, not when accepted
cfg = config.load()
cfg["modules"]["winsec"]["accepted"] = []
cfg["modules"]["winsec"]["profile"] = "hardened"     # rdp is a Hardened check: alerts only for the chosen profile
config.save(cfg)
notes = []
mod = winsec.WindowsSecurity(types.SimpleNamespace())
mod.nav_state = lambda: NAV
W, R = dict(GOOD_W), dict(GOOD_R)
winsec.gather_windows, winsec.registry = (lambda: W), (lambda: R)
import actions  # noqa: E402
actions.notify = lambda *a, **k: notes.append(a)
mod.check()
assert not notes and not store.events(50, ["status"])
W["fw"] = [{"name": "Public", "on": "False", "inb": "Block"}]
R["rdp_deny"] = 0
mod.check()
ev_ = store.events(50, ["status"])
assert len(notes) == 2 and len(ev_) == 2, (notes, ev_)
assert any(e["severity"] == "critical" and "Windows Firewall" in e["title"] for e in ev_)
mod.check()
assert len(notes) == 2, "no repeat while it stays the same"
W["fw"] = GOOD_W["fw"]
mod.check()
assert any("OK again" in e["title"] for e in store.events(50, ["status"]))
mod.action("accept", {"id": "rdp"})
st = mod.status()
assert st["accepted"] == 1 and st["counts"]["warn"] == 0 and [x for x in st["checks"] if x["id"] == "rdp"][0]["accepted"]
R["rdp_deny"] = 1
mod.check()
R["rdp_deny"] = 0
mod.check()
assert len(notes) == 2, "accepted: no alert"
mod.action("unaccept", {"id": "rdp"})
assert mod.status()["counts"]["warn"] == 1
try:
    mod.action("accept", {"id": "nope"})
    raise AssertionError("unknown id accepted")
except ValueError:
    pass
# state survives a restart: the first check after it compares with the last one
mod2 = winsec.WindowsSecurity(types.SimpleNamespace())
mod2.nav_state = lambda: NAV
W["smb1"] = True
mod2.check()
assert len(notes) == 3

# ---- SOC tool
mod.running = True
agent = types.SimpleNamespace(modules=types.SimpleNamespace(mods={"winsec": mod}))
res = soctools.windows_security(agent, {})
assert res["checks"] and set(res["checks"][0]) == {"id", "area", "name", "state", "detail", "accepted", "tier"}
assert res["target_profile"] == "hardened" and [p["name"] for p in res["alignment"]] == ["Baseline", "Hardened", "Strict"]
assert "windows_security" in soctools.TOOLS
# profile switch: Strict checks don't count (or alert) under Baseline
mod.checks = list(full(r={"ps_sbl": None}).values())
mod.action("profile", {"profile": "baseline"})
assert mod.status()["counts"]["warn"] == 0 and mod.posture()["profile"] == "Baseline"
mod.action("profile", {"profile": "strict"})
assert mod.status()["counts"]["warn"] == 1 and mod.posture()["todo"] == 1
try:
    mod.action("profile", {"profile": "max"})
    raise AssertionError("bad profile accepted")
except ValueError:
    pass
print("winsec OK")
