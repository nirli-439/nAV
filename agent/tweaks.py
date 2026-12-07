"""Registry-backed Windows tweaks shared by the Tools and Identity modules.
Each tweak is a list of (hive, key, value name, value when ON, value when OFF - None deletes it)."""
import ctypes
import logging
import winreg

log = logging.getLogger("tweaks")
HKCU, HKLM = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE
ADV = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"


def _get(hive, key, name):
    try:
        with winreg.OpenKey(hive, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def _set(hive, key, name, val):
    if val is None:
        try:
            with winreg.OpenKey(hive, key, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
                winreg.DeleteValue(k, name)
        except OSError:
            pass
        return
    with winreg.CreateKeyEx(hive, key, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
        if isinstance(val, int):
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, val)
        else:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(val))


def is_on(t):
    vals = t["values"]
    if t.get("any"):
        return any(_get(h, k, n) == on for h, k, n, on, _ in vals)
    return all(_get(h, k, n) == on for h, k, n, on, _ in vals)


def apply(t, on):
    for h, k, n, v_on, v_off in t["values"]:
        _set(h, k, n, v_on if on else v_off)
    broadcast()


def broadcast():
    """Tell Explorer and other windows that settings changed."""
    try:
        u = ctypes.windll.user32
        res = ctypes.c_ulong()
        for s in ("ShellState", "Policy", "Environment"):
            u.SendMessageTimeoutW(0xFFFF, 0x001A, 0, s, 0x0002, 2000, ctypes.byref(res))
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)      # SHCNE_ASSOCCHANGED
    except Exception:
        log.exception("broadcast")


def describe(tweaks):
    out = []
    for t in tweaks:
        try:
            st = is_on(t)
        except Exception:
            st = None
        out.append({"id": t["id"], "title": t["title"], "desc": t["desc"], "on": st, "note": t.get("note", ""),
                    "group": t.get("group", "")})
    return out
