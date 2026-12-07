"""Self-update check (no network, nothing installed):  python tests/test_appupdate.py"""
import hashlib
import io
import json
import os
import sys
import tempfile
import urllib.error

os.environ["AKAV_DATA"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
import appupdate  # noqa: E402

assert appupdate.vtuple("v0.10.0") > appupdate.vtuple("0.9.9") > appupdate.vtuple("0.6.0")
assert appupdate.current_version() == open(os.path.join(os.path.dirname(__file__), "..", "VERSION")).read().strip()

PAYLOAD = b"MZ fake installer" * 1000
release = {"tag_name": "v9.9.9", "body": "notes", "html_url": "u", "published_at": "",
           "assets": [{"name": "nAV-Setup-9.9.9.exe", "size": len(PAYLOAD), "browser_download_url": "https://github.com/dl",
                       "digest": "sha256:" + hashlib.sha256(PAYLOAD).hexdigest()}]}


class Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def fake_urlopen(req, timeout=0):
    url = req.full_url if hasattr(req, "full_url") else req
    return Resp(json.dumps(release).encode() if "api.github.com" in url else PAYLOAD)


appupdate.urllib.request.urlopen = fake_urlopen
appupdate.installed = lambda: True
ran = []
u = appupdate.AppUpdater()
u._run = ran.append

assert u.check() and u.status()["available"]
assert u.install() == {"ok": True} and ran and open(ran[0], "rb").read() == PAYLOAD

release["assets"][0]["digest"] = "sha256:" + "0" * 64            # tampered download
u._asset, ran[:] = None, []
r = u.install()
assert "doesn't match" in r["error"] and not ran

del release["assets"][0]["digest"]                                # no hash published -> refuse
u._asset = None
assert "SHA-256" in u.install()["error"] and not ran

def http404(req, timeout=0):
    raise urllib.error.HTTPError("x", 404, "nf", {}, None)
appupdate.urllib.request.urlopen = http404                        # no release yet: says so
u2 = appupdate.AppUpdater()
assert not u2.check() and "No nAV release" in u2.st["error"]
print("ok")
