"""Start a program WITHOUT the agent's administrator rights.

The agent runs elevated, but claude.exe, its settings and its hooks live in the user's profile, where any
program the user runs can change them. Starting it elevated would hand administrator rights to whoever
edits those files, so it gets a filtered token: no admin group, no privileges, medium integrity.
"""
import ntsecuritycon
import pywintypes
import subprocess
import win32api
import win32con
import win32event
import win32file
import win32process
import win32security as ws

LUA_TOKEN, DISABLE_MAX_PRIVILEGE = 0x4, 0x1
MEDIUM = "S-1-16-8192"
TIMEOUT = 258                                   # WAIT_TIMEOUT


def user_token():
    tok = ws.OpenProcessToken(win32api.GetCurrentProcess(), win32con.MAXIMUM_ALLOWED)
    t = ws.CreateRestrictedToken(tok, LUA_TOKEN | DISABLE_MAX_PRIVILEGE, None, None, None)
    user = ws.GetTokenInformation(tok, ws.TokenUser)[0]
    # an elevated token's defaults belong to Administrators; the child must be able to open its own objects
    acl = ws.ACL()
    acl.AddAccessAllowedAce(ws.ACL_REVISION, ntsecuritycon.GENERIC_ALL, user)
    acl.AddAccessAllowedAce(ws.ACL_REVISION, ntsecuritycon.GENERIC_ALL, ws.ConvertStringSidToSid("S-1-5-18"))
    ws.SetTokenInformation(t, ws.TokenOwner, user)
    ws.SetTokenInformation(t, ws.TokenDefaultDacl, acl)
    ws.SetTokenInformation(t, ws.TokenIntegrityLevel, (ws.ConvertStringSidToSid(MEDIUM), 0x20))
    return t


def _open(path, write):
    sa = pywintypes.SECURITY_ATTRIBUTES()
    sa.bInheritHandle = True
    return win32file.CreateFile(str(path), win32con.GENERIC_WRITE if write else win32con.GENERIC_READ,
                                win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE, sa,
                                win32con.CREATE_ALWAYS if write else win32con.OPEN_EXISTING, 0, None)


def spawn(args, env, cwd, stdin=None, stdout=None, stderr=None, console=False):
    """Returns a process handle. stdin/stdout/stderr are file paths; console=True opens a visible window."""
    si, files = win32process.STARTUPINFO(), []
    flags = win32con.CREATE_UNICODE_ENVIRONMENT
    if console:
        flags |= win32con.CREATE_NEW_CONSOLE
    else:
        flags |= win32con.CREATE_NO_WINDOW
        files = [_open(stdin or "NUL", False), _open(stdout or "NUL", True), _open(stderr or "NUL", True)]
        si.dwFlags = win32con.STARTF_USESTDHANDLES
        si.hStdInput, si.hStdOutput, si.hStdError = files
    try:
        hp, ht, _, _ = win32process.CreateProcessAsUser(user_token(), args[0], subprocess.list2cmdline(args), None,
                                                        None, not console, flags, env, str(cwd), si)
        ht.Close()
        return hp
    finally:
        for f in files:
            f.Close()


def wait(hp, seconds, cancelled=lambda: False):
    """Exit code, or None when it ran too long / was cancelled (it is stopped then)."""
    for _ in range(int(seconds * 2)):
        if win32event.WaitForSingleObject(hp, 500) != TIMEOUT:
            return win32process.GetExitCodeProcess(hp)
        if cancelled():
            break
    win32process.TerminateProcess(hp, 1)
    win32event.WaitForSingleObject(hp, 5000)         # its output files stay locked until it is really gone
    return None
