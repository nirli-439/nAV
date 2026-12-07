"""Registry Defender self-check - writes two HKCU test values and cleans up:  python tests/test_regdefender.py"""
import os
import sys
import tempfile
import winreg

os.environ["AKAV_DATA"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
from modules import regdefender as R  # noqa: E402

assert R.command_path(r'"C:\Program Files\App\app.exe" --min') == r"C:\Program Files\App\app.exe"
assert R.command_path(r"rundll32.exe C:\x\evil.dll,Start") == r"C:\x\evil.dll"
assert R.command_path(r"C:\Program Files\App\app.exe /background").lower() == r"c:\program files\app\app.exe"
assert R.category(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options|x.exe\Debugger") == "hijack"

RUN, WL = R.CV + r"\Run", R.NT + r"\Winlogon"
events = []
m = R.RegistryDefender(None)
m.event = lambda *a, **k: events.append(a)
m.check()                                       # baseline
try:
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN) as k:
        winreg.SetValueEx(k, "nAV-test", 0, winreg.REG_SZ, r'"C:\nope\test.exe" -x')
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, WL) as k:
        winreg.SetValueEx(k, "Shell", 0, winreg.REG_SZ, r"C:\evil\shell.exe")
    m.check()
    acts = {c["loc"].split("|")[1]: c["action"] for c in m.state["changes"]}
    assert acts.get("nAV-test") == "new", acts
    assert acts.get("Shell") == "reverted", acts
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WL) as k:
        try:
            winreg.QueryValueEx(k, "Shell")
            raise AssertionError("hijack not reverted")
        except FileNotFoundError:
            pass
    c = next(c for c in m.state["changes"] if c["loc"].endswith("|nAV-test"))
    m.action("revert", {"id": c["id"]})          # "Remove" the new startup entry
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN) as k:
        try:
            winreg.QueryValueEx(k, "nAV-test")
            raise AssertionError("startup entry not removed")
        except FileNotFoundError:
            pass
    print("events:", [e[2] for e in events])
    print("ok")
finally:
    for key, val in ((RUN, "nAV-test"), (WL, "Shell")):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, val)
        except OSError:
            pass
