"""Privacy Controls self-check (read-only on the real registry):  python tests/test_privacy.py"""
import os
import sys
import tempfile

os.environ["AKAV_DATA"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
from modules import privacy  # noqa: E402

inv = [{"name": "AnyDesk", "publisher": "AnyDesk Software GmbH", "version": "9.0"},
       {"name": "Notepad++", "publisher": "Don Ho", "version": "8"}]
f = privacy.remote_found(inv, {"rustdesk.exe": [42], "chrome.exe": [7]})
assert [r["id"] for r in f] == ["anydesk", "rustdesk"], f
assert f[0]["installed"] and not f[0]["running"] and f[1]["running"] == [42] and not f[1]["installed"]

assert privacy._filetime(116444736000000000) == 0
w = privacy.webcam_apps()
assert w["camera"] in ("Allow", "Deny") and isinstance(w["apps"], list)
names = [a["name"].lower() for a in w["apps"]]
assert len(names) == len(set((a["packaged"], a["name"].lower()) for a in w["apps"])), "deduped per program"
for a in w["apps"][:8]:
    print("%-28s %-6s in_use=%s" % (a["name"], a["access"], a["in_use"]))
assert len({p["id"] for p in privacy.PRIVACY}) == len(privacy.PRIVACY)
print("ok")
