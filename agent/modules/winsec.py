"""Windows Security: what the Security Center would show, checked by nAV itself.

Only Microsoft-approved security vendors (MVI members) can register with Windows Security Center, so Windows
can't show nAV there. This module looks at the same things itself - antivirus, firewall, Windows Update, account
and device protection - and alerts when one of them gets worse.
"""
import json
import logging
import threading
import time
import winreg

import actions
import store
import updater

from . import Module, module_dir, ps

log = logging.getLogger("winsec")
STATES = ("good", "info", "warn", "bad")
AREAS = ["Virus & threat protection", "Firewall & network", "Windows Update", "Account protection", "Device security",
         "App & browser control", "Recovery"]

# Alignment profiles, loosely after the usual three tiers of Windows hardening. They are cumulative: Hardened
# includes everything in Baseline, Strict everything in Hardened. A check id not listed here is information only.
PROFILES = [
    {"id": "baseline", "name": "Baseline", "like": "Essential home protection",
     "desc": "The layers every PC should have: antivirus with fresh signatures, firewall, automatic updates, UAC, "
             "drive encryption, SmartScreen, ransomware protection, screen lock and restore points.",
     "checks": ["nav_rt", "nav_sigs", "nav_scan", "nav_tamper", "nav_ransom", "nav_web", "fw", "wu_service", "wu_last",
                "wu_pause", "reboot", "uac", "bitlocker", "smartscreen", "screenlock", "restore"]},
    {"id": "hardened", "name": "Hardened", "like": "Microsoft security baseline / CIS Level 1",
     "desc": "Shrinks the attack surface without getting in the way: daily work as a standard user, memory integrity, "
             "LSA protection, exploit rules (like ASR), Office macros blocked, encrypted DNS, no SMBv1, RDP or AutoRun.",
     "checks": ["nav_driver", "nav_exploit", "std_user", "hvci", "lsa", "secureboot", "tpm", "smb1", "rdp", "autorun",
                "macros", "doh", "ps_v2"]},
    {"id": "strict", "name": "Strict", "like": "CIS Level 2 - high-risk use",
     "desc": "For a high-risk PC: only allowed programs may run (AppLocker / App Control), Windows Sandbox for suspicious "
             "files, PowerShell logging, USB storage can't run programs, no test-signed drivers.",
     "checks": ["allowlist", "sandbox", "ps_logging", "usb", "testsign"]},
]
TIER = {c: i for i, p in enumerate(PROFILES) for c in p["checks"]}
PROFILE_IDS = [p["id"] for p in PROFILES]


def tier_of(cid):
    return TIER.get(cid)


def alignment(checks, accepted=(), target="baseline"):
    """Per profile (cumulative): how many of its checks pass. 'info' rows are not applicable here and don't count.
    Accepted warnings are the user's own decision: they are left out of the score but listed."""
    acc = set(accepted)
    t = PROFILE_IDS.index(target) if target in PROFILE_IDS else 0
    out = []
    for i, p in enumerate(PROFILES):
        rows = [c for c in checks if tier_of(c["id"]) is not None and tier_of(c["id"]) <= i and c["state"] != "info"]
        ok = [c for c in rows if c["state"] == "good"]
        accd = [c for c in rows if c["state"] != "good" and c["id"] in acc]
        todo = [c for c in rows if c["state"] != "good" and c["id"] not in acc]
        n = len(rows) - len(accd)
        out.append({"id": p["id"], "name": p["name"], "like": p["like"], "desc": p["desc"], "target": i == t,
                    "total": len(rows), "passed": len(ok), "accepted": len(accd), "todo": [c["id"] for c in todo],
                    "bad": sum(1 for c in todo if c["state"] == "bad"),
                    "score": round(100 * len(ok) / n) if n else 100, "aligned": not todo and bool(rows)})
    return out

GATHER = r"""
$ErrorActionPreference='SilentlyContinue'
$o=[ordered]@{}
$mp=Get-MpComputerStatus
if($mp){$o.mp=@{rt=[bool]$mp.RealTimeProtectionEnabled;av=[bool]$mp.AntivirusEnabled;mode=[string]$mp.AMRunningMode}}
$o.wsc=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | % {@{name=[string]$_.displayName;state=[int]$_.productState}})
$o.fw=@(Get-NetFirewallProfile | % {@{name=[string]$_.Name;on=[string]$_.Enabled;inb=[string]$_.DefaultInboundAction}})
$o.mpssvc=[string](Get-Service MpsSvc).Status
$o.wu=[string](Get-Service wuauserv).StartType
try{$h=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();$n=$h.GetTotalHistoryCount();$last=$null
 foreach($e in $h.QueryHistory(0,[Math]::Min($n,100))){if($e.ResultCode -eq 2 -and $e.Operation -eq 1 -and (-not $last -or $e.Date -gt $last)){$last=$e.Date}}
 if($last){$o.wu_last=[long](($last.ToUniversalTime())-[datetime]'1970-01-01').TotalSeconds}}catch{}
$bl=Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'"
if($bl){$o.bitlocker=[int]$bl.ProtectionStatus}
$t=Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm
if($t){$o.tpm=@{on=[bool]$t.IsEnabled_InitialValue;ver=[string](($t.SpecVersion -split ',')[0])}}
$dg=Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard
if($dg){$o.vbs=[int]$dg.VirtualizationBasedSecurityStatus;$o.hvci=[bool](@($dg.SecurityServicesRunning) -contains 2)}
$s=Get-SmbServerConfiguration
if($s){$o.smb1=[bool]$s.EnableSMB1Protocol}
if($dg){$o.ci=[int]$dg.CodeIntegrityPolicyEnforcementStatus;$o.umci=[int]$dg.UsermodeCodeIntegrityPolicyEnforcementStatus}
try{$o.applocker=[int](@((Get-AppLockerPolicy -Effective).RuleCollections | % {$_.Count}) | Measure-Object -Sum).Sum}catch{}
$o.admin_user=[bool](@(& "$env:windir\System32\whoami.exe" /groups /fo csv) -match 'S-1-5-32-544')
$elev=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$o.sandbox=[bool](Test-Path "$env:windir\System32\WindowsSandbox.exe")
$f=Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root
$o.psv2=if($f){[string]$f.State}else{'Removed'}
if($elev){$rp=@(Get-CimInstance -ClassName SystemRestore -Namespace root/default);$o.rp_count=$rp.Count
$o.rp_on=[bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SPP\Clients' -EA 0 | Get-Member -MemberType NoteProperty | ? {$_.Name -like '{09F7EDC5*'})}else{$rp=@()}
if($rp.Count){$t=($rp | % {[Management.ManagementDateTimeConverter]::ToDateTime($_.CreationTime)} | Sort-Object)[-1];$o.rp_last=[long](($t.ToUniversalTime())-[datetime]'1970-01-01').TotalSeconds}
[pscustomobject]$o | ConvertTo-Json -Depth 4 -Compress
"""


def reg(path, name, hive=winreg.HKEY_LOCAL_MACHINE):
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def reg_exists(path):
    try:
        winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY))
        return True
    except OSError:
        return False


def reg_any_value(path, name, hive=winreg.HKEY_LOCAL_MACHINE, depth=4):
    """True if any subkey (to depth) of path has value name set to non-zero."""
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            try:
                if winreg.QueryValueEx(k, name)[0]:
                    return True
            except OSError:
                pass
            if depth:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(k, i)
                    except OSError:
                        return False
                    if reg_any_value(path + "\\" + sub, name, hive, depth - 1):
                        return True
                    i += 1
    except OSError:
        return False
    return False


OFFICE_APPS = ("word", "excel", "powerpoint")


def office():
    """None when Office isn't installed; else the weakest macro setting across Word/Excel/PowerPoint."""
    H = winreg.HKEY_CURRENT_USER
    if not (reg_exists(r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration") or reg_exists(r"SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot")
            or reg_exists(r"SOFTWARE\Microsoft\Office\15.0\Common\InstallRoot")):
        return None
    out = {"vba": [], "block_internet": []}
    for app in OFFICE_APPS:
        v = reg(r"Software\Policies\Microsoft\Office\16.0\%s\Security" % app, "VBAWarnings", H)
        if v is None:
            v = reg(r"Software\Microsoft\Office\16.0\%s\Security" % app, "VBAWarnings", H)
        out["vba"].append(v)
        out["block_internet"].append(reg(r"Software\Policies\Microsoft\Office\16.0\%s\Security" % app, "blockcontentexecutionfrominternet", H))
    return out


def registry():
    pol = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    H = winreg.HKEY_CURRENT_USER
    desk, pdesk = r"Control Panel\Desktop", r"Software\Policies\Microsoft\Windows\Control Panel\Desktop"
    expl = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    usb = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
    return {
        "inactivity": reg(pol, "InactivityTimeoutSecs"),
        "ss_active": reg(pdesk, "ScreenSaveActive", H) or reg(desk, "ScreenSaveActive", H),
        "ss_secure": reg(pdesk, "ScreenSaverIsSecure", H) or reg(desk, "ScreenSaverIsSecure", H),
        "ss_timeout": reg(pdesk, "ScreenSaveTimeOut", H) or reg(desk, "ScreenSaveTimeOut", H),
        "dynamic_lock": reg(r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "EnableGoodbye", H),
        "autorun": max([v for v in (reg(expl, "NoDriveTypeAutoRun"), reg(expl, "NoDriveTypeAutoRun", H)) if v is not None], default=None),
        "noautorun": reg(expl, "NoAutorun") or reg(expl, "NoAutorun", H),
        "usb_deny_all": reg(usb, "Deny_All"),
        "usb_deny_exec": reg(usb + r"\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}", "Deny_Execute"),
        "ps_sbl": reg(r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging"),
        "doh_policy": reg(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "DoHPolicy"),
        "doh_auto": reg(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", "EnableAutoDoh"),
        "doh_iface": reg_any_value(r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters", "DohFlags"),
        "sac": reg(r"SYSTEM\CurrentControlSet\Control\CI\Policy", "VerifiedAndReputablePolicyState"),
        "office": office(),
        "boot": str(reg(r"SYSTEM\CurrentControlSet\Control", "SystemStartOptions") or "").upper(),
        "secureboot": reg(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled"),
        "lua": reg(pol, "EnableLUA"), "consent": reg(pol, "ConsentPromptBehaviorAdmin"),
        "rdp_deny": reg(r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"),
        "ppl": reg(r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL"),
        "smartscreen": reg(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled"),
        "smartscreen_policy": reg(r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen"),
        "wu_pause": reg(r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings", "PauseUpdatesExpiryTime"),
        "reboot": reg_exists(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
        or reg_exists(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"),
    }


def gather_windows():
    try:
        out = ps(GATHER, timeout=120, check=False).strip()
        return json.loads(out[out.find("{"):]) if "{" in out else {}
    except Exception as e:
        log.warning("gather: %s", e)
        return {}


def _iso_ts(s):
    try:
        return time.mktime(time.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
    except (ValueError, OverflowError):
        return None


def days(t, now):
    return (now - t) / 86400 if t else None


def evaluate(nav, w, r, now=None):
    """nav: nAV's own state; w: what PowerShell found; r: registry values. Returns the list of checks."""
    now = now or time.time()
    out = []

    def add(cid, area, name, state, detail, how=""):
        out.append({"id": cid, "area": AREAS[area], "name": name, "state": state, "detail": detail, "how": how})

    # ---- virus & threat protection (nAV itself)
    if nav.get("rt_active"):
        add("nav_rt", 0, "nAV real-time protection", "good", "On - files are scanned when they are written and programs when they start.")
    elif nav.get("rt_paused"):
        add("nav_rt", 0, "nAV real-time protection", "warn", "Paused by you.", "It resumes by itself, or use Resume protection in the tray menu.")
    else:
        add("nav_rt", 0, "nAV real-time protection", "bad", "Off - new files and programs are not scanned.", "Turn it on in the Protection tab.")
    d = nav.get("driver") or {}
    if d.get("connected"):
        add("nav_driver", 0, "nAV kernel driver", "good", "Connected - known malware is blocked before it can start.")
    elif d.get("loaded"):
        add("nav_driver", 0, "nAV kernel driver", "warn", "Loaded, but the agent is not connected to it.", "Restart the nAV agent.")
    else:
        add("nav_driver", 0, "nAV kernel driver", "warn", "Not installed - malware is stopped right after it starts instead of before.",
            "Install it with driver\\install-driver.ps1.")
    age = days(nav.get("sig_updated"), now)
    if age is None:
        add("nav_sigs", 0, "Signatures", "bad", "No signature update has finished yet.", "Settings → Update now.")
    else:
        add("nav_sigs", 0, "Signatures", "good" if age <= 2 else "warn" if age <= 7 else "bad",
            "Updated %s." % ago(age) + (" %s signatures." % format(nav["sig_count"], ",") if nav.get("sig_count") else ""),
            "" if age <= 2 else "Settings → Update now, and check the update log for errors.")
    age = days(nav.get("last_scan"), now)
    add("nav_scan", 0, "Last full or quick scan", "info" if age is None else "good" if age <= 8 else "warn",
        "No scan has finished yet." if age is None else "Finished %s." % ago(age), "" if age is not None and age <= 8 else "Run a quick scan.")
    mp = w.get("mp")
    if mp and mp.get("rt"):
        add("defender", 0, "Microsoft Defender", "info", "Real-time protection is on too, so files are scanned twice.")
    elif w:
        add("defender", 0, "Microsoft Defender", "info", "Off - nAV is this PC's antivirus.")
    wsc = [p for p in w.get("wsc") or [] if p.get("name")]
    if wsc or w:
        on = [p["name"] for p in wsc if (int(p.get("state") or 0) >> 12) & 1]
        add("wsc", 0, "What Windows Security shows", "info",
            ("It lists %s as the active antivirus." % ", ".join(on) if on else
             "It may say there is no active antivirus: only Microsoft-approved vendors can register there, so it can't see nAV.")
            + " This page shows nAV's own view instead.")

    # ---- firewall & network
    fw = w.get("fw") or []
    if fw:
        off = [p["name"] for p in fw if str(p.get("on")).lower() not in ("true", "1")]
        allow = [p["name"] for p in fw if str(p.get("inb")).lower() == "allow"]
        if w.get("mpssvc") and w["mpssvc"].lower() != "running":
            add("fw", 1, "Windows Firewall", "bad", "The firewall service is %s." % w["mpssvc"].lower(), "Start the Windows Defender Firewall service.")
        elif off:
            add("fw", 1, "Windows Firewall", "bad", "Off for the %s network%s." % (", ".join(off), "s" if len(off) > 1 else ""),
                "Turn it back on in nAV's Firewall page.")
        elif allow:
            add("fw", 1, "Windows Firewall", "bad", "Lets in every incoming connection on the %s network." % ", ".join(allow),
                "Set incoming connections to Block.")
        else:
            add("fw", 1, "Windows Firewall", "good", "On for all networks; incoming connections are blocked unless a rule allows them.")
    if w.get("smb1") is not None:
        add("smb1", 1, "SMBv1 file sharing", "bad" if w["smb1"] else "good",
            "On - the old protocol that WannaCry spread through." if w["smb1"] else "Off.",
            "Turn off 'SMB 1.0/CIFS File Sharing Support' in Windows Features." if w["smb1"] else "")
    if r.get("rdp_deny") is not None:
        add("rdp", 1, "Remote Desktop", "warn" if r["rdp_deny"] == 0 else "good",
            "On - this PC accepts Remote Desktop logins." if r["rdp_deny"] == 0 else "Off.",
            "Turn it off in Settings → System → Remote Desktop if you don't use it." if r["rdp_deny"] == 0 else "")

    # ---- windows update
    if w.get("wu"):
        add("wu_service", 2, "Windows Update service", "bad" if w["wu"].lower() == "disabled" else "good",
            "Disabled - Windows can't install security updates." if w["wu"].lower() == "disabled" else "Allowed to run.",
            "Set the Windows Update service back to Manual." if w["wu"].lower() == "disabled" else "")
    pause = _iso_ts(r.get("wu_pause")) if r.get("wu_pause") else None
    if pause and pause > now:
        add("wu_pause", 2, "Updates paused", "warn", "Paused until %s." % time.strftime("%Y-%m-%d", time.localtime(pause)),
            "Settings → Windows Update → Resume updates.")
    age = days(w.get("wu_last"), now)
    if age is not None:
        add("wu_last", 2, "Last Windows update installed", "good" if age <= 35 else "warn" if age <= 60 else "bad",
            ago(age).capitalize() + ".", "" if age <= 35 else "Settings → Windows Update → Check for updates.")
    if r.get("reboot"):
        add("reboot", 2, "Restart needed", "warn", "Updates are waiting for a restart to finish.", "Restart the PC.")

    # ---- account protection
    if r.get("lua") == 0:
        add("uac", 3, "User Account Control", "bad", "Off - every program runs with full administrator rights.", "Turn UAC back on (needs a restart).")
    elif r.get("consent") == 0:
        add("uac", 3, "User Account Control", "bad", "Programs get administrator rights without asking you.",
            "Control Panel → User Account Control settings → move the slider up.")
    elif r.get("lua") is not None:
        add("uac", 3, "User Account Control", "good", "On - programs ask before they get administrator rights.")
    if r.get("ppl") is not None or w:
        add("lsa", 3, "LSA protection", "good" if r.get("ppl") in (1, 2) else "warn",
            "On - other programs can't read saved passwords out of memory." if r.get("ppl") in (1, 2) else
            "Off - password stealers like Mimikatz can read login secrets from memory.",
            "" if r.get("ppl") in (1, 2) else "Windows Security → Device security → Core isolation → Local Security Authority protection.")

    # ---- device security
    testsign = "TESTSIGNING" in (r.get("boot") or "")
    if r.get("secureboot") is not None:
        add("secureboot", 4, "Secure Boot", "good" if r["secureboot"] == 1 else "warn",
            "On." if r["secureboot"] == 1 else "Off - code that loads before Windows (bootkits) isn't checked."
            + (" Test signing (below) only works with it off." if testsign else ""),
            "" if r["secureboot"] == 1 else "Turn it on in the PC's UEFI settings" + (" - after nAV's driver is properly signed." if testsign else "."))
    if testsign:
        add("testsign", 4, "Driver test signing", "warn",
            "On - Windows loads drivers signed with any self-made certificate. nAV's driver needs this, but malicious drivers can use it too.",
            "Off only after nAV's driver gets Microsoft attestation signing (needs a company EV certificate).")
    if w.get("vbs") is not None:
        add("hvci", 4, "Memory integrity", "good" if w.get("hvci") else "warn",
            "On - kernel memory is protected by the hypervisor." if w.get("hvci") else "Off - a malicious driver can change the Windows kernel.",
            "" if w.get("hvci") else "Windows Security → Device security → Core isolation. Check nAV's driver still loads afterwards.")
    if "tpm" in w:
        t = w["tpm"] or {}
        add("tpm", 4, "TPM security chip", "good" if t.get("on") else "warn",
            ("TPM %s, on." % t.get("ver")) if t.get("on") else "Present but off.", "" if t.get("on") else "Turn it on in the UEFI settings.")
    if "bitlocker" in w:
        add("bitlocker", 4, "Drive encryption (BitLocker)", "good" if w["bitlocker"] == 1 else "warn",
            "The system drive is encrypted." if w["bitlocker"] == 1 else "The system drive is not encrypted - anyone with the disk can read your files.",
            "" if w["bitlocker"] == 1 else "Settings → Privacy & security → Device encryption, or BitLocker on Pro.")

    # ---- app & browser control
    ss, ssp = r.get("smartscreen"), r.get("smartscreen_policy")
    if ss is not None or ssp is not None:
        off = ssp == 0 or (ssp is None and str(ss).lower() == "off")
        add("smartscreen", 5, "SmartScreen for apps", "warn" if off else "good",
            "Off - Windows doesn't warn about unknown downloaded programs." if off else "On - unknown downloaded programs get a warning.",
            "Windows Security → App & browser control → Reputation-based protection." if off else "")

    # ---- nAV modules standing in for Windows features nAV replaces
    mods = nav.get("mods")
    if mods is not None:
        def mod(cid, area, mid, name, on, off, how):
            run = mods.get(mid)
            add(cid, area, name, "good" if run else "warn", on if run else off, "" if run else how)
        mod("nav_tamper", 0, "registry", "Tamper protection (Registry Defender)",
            "On - changes to security settings, startup entries and nAV itself are reverted.",
            "Off - malware can switch off security settings without anyone noticing.", "Turn on Registry Defender.")
        mod("nav_ransom", 0, "ransomware", "Ransomware protection",
            "On - like Controlled Folder Access: mass file encryption is detected and stopped.",
            "Off - nothing stops a program that starts encrypting your documents.", "Turn on the Ransomware module.")
        mod("nav_web", 5, "web", "Web protection",
            "On - known malicious and phishing sites are blocked.", "Off - dangerous websites are not blocked.",
            "Turn on Web Protection.")
        mod("nav_exploit", 5, "exploit", "Exploit protection (attack surface rules)",
            "On - like Defender's ASR rules: Office, browsers and script hosts can't start risky child programs.",
            "Off - documents and browsers may start PowerShell or other tools without being stopped.",
            "Turn on Exploit Protection.")

    # ---- account protection: daily work as a standard user
    if w.get("admin_user") is not None:
        add("std_user", 3, "Daily account", "warn" if w["admin_user"] else "good",
            "You use an administrator account every day - malware that tricks a UAC prompt gets full control."
            if w["admin_user"] else "A standard account - changing the system needs another account's password.",
            "Create a separate admin account, then make your daily account a standard user (Settings → Accounts → "
            "Other users). nAV keeps running either way." if w["admin_user"] else "")
    # screen lock
    if any(r.get(k) is not None for k in ("inactivity", "ss_active", "dynamic_lock")):
        try:
            to = int(r.get("ss_timeout") or 0)
        except ValueError:
            to = 0
        ina = int(r.get("inactivity") or 0)
        ss = str(r.get("ss_active")) == "1" and str(r.get("ss_secure")) == "1" and 0 < to <= 900
        if (0 < ina <= 900) or ss:
            add("screenlock", 3, "Automatic screen lock", "good",
                "The PC locks after %d minutes without use." % round((ina if 0 < ina <= 900 else to) / 60))
        else:
            add("screenlock", 3, "Automatic screen lock", "warn",
                "No lock after inactivity" + (" (Dynamic Lock is on, which only locks when your phone leaves)" if r.get("dynamic_lock") else "")
                + " - an unattended PC stays signed in.",
                "Settings → Personalization → Lock screen → Screen saver: tick 'On resume, display logon screen', wait 5-15 minutes.")

    # ---- app & browser control: macros, PowerShell, allowlisting, sandbox, USB
    o = r.get("office", "?")
    if o is None:
        add("macros", 5, "Office macros", "info", "Microsoft Office isn't installed - nothing to block.")
    elif o != "?":
        vba = [v for v in o.get("vba") or []]
        if any(v == 1 for v in vba):
            add("macros", 5, "Office macros", "bad", "Macros are set to run without asking in at least one Office app.",
                "File → Options → Trust Center → Macro settings → Disable all macros with notification.")
        elif all(v in (3, 4) for v in vba) or all(v == 1 for v in o.get("block_internet") or []):
            add("macros", 5, "Office macros", "good", "Blocked - only signed macros (or none) can run.")
        else:
            add("macros", 5, "Office macros", "good",
                "Office's default: macros in files from the internet are blocked, others ask first.")
    if w.get("psv2"):
        on = w["psv2"].lower() == "enabled"
        add("ps_v2", 5, "PowerShell 2.0", "warn" if on else "good",
            "Installed - attackers use it to get around PowerShell's logging and AMSI scanning." if on else "Removed.",
            "Windows Features → untick 'Windows PowerShell 2.0'." if on else "")
    if "ps_sbl" in r:
        add("ps_logging", 5, "PowerShell script logging", "good" if r.get("ps_sbl") == 1 else "warn",
            "On - every PowerShell script that runs is written to the event log." if r.get("ps_sbl") == 1 else
            "Off - malicious PowerShell leaves no trace of what it ran.",
            "" if r.get("ps_sbl") == 1 else "Group Policy → Administrative Templates → Windows PowerShell → Turn on PowerShell Script Block Logging.")
    if "umci" in w or "applocker" in w or r.get("sac") is not None:
        al, um, sac = int(w.get("applocker") or 0), int(w.get("umci") or 0), r.get("sac")
        if um == 2 or sac == 1 or al:
            what = "Smart App Control" if sac == 1 else "App Control (WDAC)" if um == 2 else "AppLocker (%d rules)" % al
            add("allowlist", 5, "Only allowed programs run", "good", "On - %s." % what)
        else:
            add("allowlist", 5, "Only allowed programs run", "warn",
                "Off - any program can run" + (" (App Control is only auditing)" if um == 1 else "") + "; nAV checks it, but doesn't stop unknown-but-clean-looking ones.",
                "AppLocker or App Control for Business in audit mode first, then enforce. Smart App Control needs a clean Windows install.")
    if "sandbox" in w:
        add("sandbox", 5, "Windows Sandbox", "good" if w["sandbox"] else "warn",
            "Installed - open suspicious files in a throw-away Windows." if w["sandbox"] else "Not installed.",
            "" if w["sandbox"] else "Windows Features → tick 'Windows Sandbox' (Pro and higher).")
    if "usb_deny_all" in r:
        if r.get("usb_deny_all") == 1 or r.get("usb_deny_exec") == 1:
            add("usb", 4, "USB storage", "good", "Restricted - " + ("all removable storage is blocked." if r.get("usb_deny_all") == 1 else "programs on USB drives can't run."))
        else:
            add("usb", 4, "USB storage", "warn", "Any USB drive can be used and programs on it can run (nAV still scans them).",
                "Group Policy → System → Removable Storage Access → Removable Disks: Deny execute access.")
    if "autorun" in r:
        off = (r.get("autorun") or 0) >= 255 or r.get("noautorun") == 1
        add("autorun", 4, "AutoRun / AutoPlay", "good" if off else "warn",
            "Off for all drives." if off else "Can start programs from inserted drives and discs.",
            "" if off else "Settings → Bluetooth & devices → AutoPlay → off.")

    # ---- firewall & network: encrypted DNS
    if "doh_iface" in r:
        enc = r.get("doh_iface") or r.get("doh_policy") in (2, 3) or r.get("doh_auto") == 2 or nav.get("vpn_up")
        add("doh", 1, "Encrypted DNS", "good" if enc else "warn",
            ("On - " + ("the VPN tunnel carries DNS." if nav.get("vpn_up") and not r.get("doh_iface") else "Windows asks DNS over HTTPS."))
            if enc else "Off - the network you are on can see and change which sites you look up.",
            "" if enc else "Settings → Network → your adapter → DNS server assignment → Edit → DNS over HTTPS: On (e.g. 1.1.1.1 or 9.9.9.9). "
            "Use Windows' setting, not the browser's: nAV's web filter needs to see lookups.")

    # ---- recovery
    if "rp_count" in w:
        age = days(w.get("rp_last"), now)
        if not w["rp_count"]:
            add("restore", 6, "Restore points", "warn",
                "None - if a change or an infection breaks Windows there is nothing to roll back to." + ("" if w.get("rp_on") else " System Protection looks off."),
                "Create one below before changing security settings (turns on in System Properties → System Protection).")
        else:
            add("restore", 6, "Restore points", "good" if age is not None and age <= 30 else "warn",
                "%d saved, newest %s." % (w["rp_count"], ago(age) if age is not None else "unknown"),
                "" if age is not None and age <= 30 else "Create a fresh one before changing security settings.")
    for c in out:
        t = tier_of(c["id"])
        c["tier"] = PROFILE_IDS[t] if t is not None else ""
    return out


def ago(d):
    if d < 1 / 24:
        return "just now"
    if d < 1:
        return "%d hour%s ago" % (round(d * 24), "" if round(d * 24) == 1 else "s")
    return "%d day%s ago" % (round(d), "" if round(d) == 1 else "s")


class WindowsSecurity(Module):
    id = "winsec"
    name = "Windows Security"
    summary = ("What Windows Security Center would show - antivirus, firewall, updates, account and device protection - "
               "checked by nAV itself, with an alert when something gets worse.")
    notify_category = "protection"

    def __init__(self, agent):
        super().__init__(agent)
        self.stop_ev = threading.Event()
        self.kick = threading.Event()
        self.path = module_dir("winsec") / "state.json"
        try:
            self.state = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            self.state = {}
        self.checks, self.checked, self.checking, self.restoring = [], 0, False, False

    def nav_state(self):
        a = self.agent
        sig = (updater.read_status() or {})
        scans = [s for s in store.scans(30) if s["kind"] in ("quick", "full") and s["state"] == "done"]
        mods = {k: bool(m.running and not m.error) for k, m in a.modules.mods.items()}
        vpn = a.modules.mods.get("vpn")
        try:
            vpn_up = bool(vpn and vpn.running and vpn.active())
        except Exception:
            vpn_up = False
        return {"mods": mods, "vpn_up": vpn_up,
                "rt_active": a.rt.enabled and a.rt.active, "rt_paused": a.rt.enabled and a.rt.paused_until > time.time(),
                "driver": a.state_driver(), "sig_updated": sig.get("finished"),
                "sig_count": (sig.get("stats") or {}).get("total"), "last_scan": max((s["finished"] or 0 for s in scans), default=None)}

    def check(self):
        self.checking = True
        try:
            checks = evaluate(self.nav_state(), gather_windows(), registry())
        finally:
            self.checking = False
        prev, accepted = self.state.get("prev") or {}, set(self.cfg().get("accepted") or [])
        t = self.target_index()
        # alert only about what the chosen profile asks for (and the untiered basics)
        worse = [c for c in checks if c["id"] in prev and STATES.index(c["state"]) > STATES.index(prev[c["id"]])
                 and c["state"] in ("warn", "bad") and c["id"] not in accepted and (tier_of(c["id"]) or 0) <= t]
        better = [c for c in checks if c["id"] in prev and prev[c["id"]] in ("warn", "bad") and c["state"] == "good"]
        for c in worse:
            self.event("status", "critical" if c["state"] == "bad" else "warning", "%s: %s" % (c["name"], c["detail"]), "",
                       {"check": c["id"], "was": prev[c["id"]], "now": c["state"]}, notify=True)
        for c in better:
            self.event("status", "info", "%s is OK again" % c["name"], "", {"check": c["id"]})
        self.state["prev"] = {c["id"]: c["state"] for c in checks}
        self.checks, self.checked = checks, time.time()
        try:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.state), "utf-8")
            tmp.replace(self.path)
        except OSError:
            log.exception("save")
        return checks

    def _loop(self, stop):
        import pythoncom
        pythoncom.CoInitialize()
        try:
            stop.wait(20)                                      # let the rest of nAV start first
            while not stop.is_set():
                try:
                    self.check()
                    self.error = ""
                except Exception as e:
                    log.exception("check")
                    self.error = str(e)
                self.kick.wait(max(60, int(self.cfg().get("check_minutes", 10) or 10) * 60))
                self.kick.clear()
        finally:
            pythoncom.CoUninitialize()

    def start(self):
        self.stop_ev = threading.Event()
        threading.Thread(target=self._loop, args=(self.stop_ev,), daemon=True, name="winsec").start()

    def stop(self):
        self.stop_ev.set()
        self.kick.set()

    def on_settings(self):
        pass

    def target(self):
        p = self.cfg().get("profile") or "baseline"
        return p if p in PROFILE_IDS else "baseline"

    def target_index(self):
        return PROFILE_IDS.index(self.target())

    def status(self):
        acc = set(self.cfg().get("accepted") or [])
        t = self.target_index()
        rows = [dict(c, accepted=c["id"] in acc and c["state"] in ("warn", "bad"),
                     required=(tier_of(c["id"]) or 0) <= t) for c in self.checks]
        # counts are about what the chosen profile asks for; stricter profiles' gaps are shown but not counted
        n = {s: sum(1 for c in rows if c["state"] == s and not c["accepted"] and c["required"]) for s in STATES}
        return {"checked": self.checked, "checking": self.checking, "areas": AREAS, "checks": rows, "counts": n,
                "accepted": sum(1 for c in rows if c["accepted"]), "profile": self.target(),
                "profiles": alignment(self.checks, acc, self.target()), "restoring": self.restoring}

    def posture(self):
        """Small summary for the overview."""
        if not self.checked:
            return None
        s = self.status()
        p = next(x for x in s["profiles"] if x["target"])
        return {"profile": p["name"], "score": p["score"], "aligned": p["aligned"], "todo": len(p["todo"]),
                "bad": p["bad"], "passed": p["passed"], "total": p["total"] - p["accepted"], "checked": self.checked}

    def restore_point(self):
        self.restoring = True
        try:
            out = ps("Checkpoint-Computer -Description 'nAV - before security changes' -RestorePointType MODIFY_SETTINGS "
                     "-WarningVariable w -WarningAction SilentlyContinue; if($w){'WARN:' + ($w -join ' ')}", timeout=300, check=False)
        finally:
            self.restoring = False
        self.kick.set()
        if "WARN:" in out:
            return {"ok": False, "error": "Windows didn't create one: " + out.split("WARN:", 1)[1].strip()[:300]}
        return {"ok": True}

    def action(self, name, args):
        if name == "check":
            self.kick.set()
            return {"ok": True}
        if name == "profile":
            p = str(args.get("profile") or "")
            if p not in PROFILE_IDS:
                raise ValueError("unknown profile")
            self.save_cfg({"profile": p})
            return {"ok": True}
        if name == "restore_point":
            if self.restoring:
                return {"ok": False, "error": "Already creating one"}
            try:
                return self.restore_point()
            except Exception as e:
                return {"ok": False, "error": str(e)[:300]}
        if name in ("accept", "unaccept"):
            cid = str(args.get("id") or "")
            if cid not in {c["id"] for c in self.checks}:
                raise ValueError("unknown check")
            acc = [x for x in (self.cfg().get("accepted") or []) if x != cid] + ([cid] if name == "accept" else [])
            self.save_cfg({"accepted": acc})
            return {"ok": True}
        return super().action(name, args)
