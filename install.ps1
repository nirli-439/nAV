<#
  nAV installer  (nAV - personal antivirus by nir-hl, built on the AkesoAV engine)
  - copies the agent, engine, dashboard and a private Python runtime to
    C:\Program Files\nAV (writable only by administrators)
  - locks C:\ProgramData\nAV (config, signatures, quarantine, logs) to admins
  - installs WireGuard (VPN module) from download.wireguard.com, signature verified
  - registers the "nAV Agent" scheduled task: runs elevated at your logon,
    restarts automatically if it crashes
  - migrates an older AkesoAV install (data, quarantine, settings) automatically
  Usage:  powershell -ExecutionPolicy Bypass -File install.ps1 [-Uninstall]
  -FromSetup: called hidden by nAV-Setup.exe (Inno), which owns the files, shortcuts and
              Apps & Features entry - only the agent task, ACLs, WireGuard and migration run here.
#>
param([switch]$Uninstall, [switch]$FromSetup)
$ErrorActionPreference = "Stop"
# PowerShell 7 module paths in PSModulePath break Windows PowerShell 5.1 cmdlets (Get-AuthenticodeSignature...)
$env:PSModulePath = "$env:ProgramFiles\WindowsPowerShell\Modules;$env:SystemRoot\system32\WindowsPowerShell\v1.0\Modules"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    $a = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($Uninstall) { $a += " -Uninstall" }
    Start-Process powershell -ArgumentList $a -Verb RunAs
    exit
}

$Repo     = Split-Path -Parent $PSCommandPath
$Dest     = Join-Path $env:ProgramFiles "nAV"
$Data     = Join-Path $env:ProgramData "nAV"
$TaskName = "nAV Agent"
$OldDest  = Join-Path $env:ProgramFiles "AkesoAV"
$OldData  = Join-Path $env:ProgramData "AkesoAV"
$OldTask  = "AkesoAV Agent"
$LogFile  = Join-Path $env:TEMP "nav-install.log"
Start-Transcript -Path $LogFile -Force | Out-Null

function Stop-Agent {
    foreach ($t in $TaskName, $OldTask) { Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue }
    # supervisor first (otherwise it restarts the agent), then agent, workers and app window
    foreach ($pat in 'agent[\\/]supervisor\.py', 'agent[\\/](main|scanworker|app)\.py') {
        Get-CimInstance Win32_Process -Filter "Name like 'python%' or Name = 'nAV.exe'" |
            Where-Object { $_.CommandLine -match $pat -and $_.CommandLine -notmatch 'AKAV_DATA' -and
                           ($_.ExecutablePath -like "$Dest\*" -or $_.ExecutablePath -like "$OldDest\*") } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    }
    Start-Sleep -Seconds 2
}
# Explorer right-click: "Scan with nAV" (files, folders, drives), "Run in nAV sandbox" (programs/scripts).
# Classic verbs: on Windows 11 they are under "Show more options".
$MenuKeys = '*\shell\nAV.Scan', 'Directory\shell\nAV.Scan', 'Drive\shell\nAV.Scan', '*\shell\nAV.Sandbox'
function Remove-ContextMenu {
    foreach ($k in $MenuKeys) { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree("Software\Classes\$k", $false) }
}
function Add-ContextMenu($exe, $app, $ico) {
    Remove-ContextMenu
    $sandboxTypes = (".exe .msi .bat .cmd .ps1 .vbs .js .jar .scr .com .hta .lnk" -split ' ' |
                     ForEach-Object { "System.FileExtension:=$_" }) -join ' OR '
    foreach ($k in $MenuKeys) {
        $sb = $k -like '*Sandbox'
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Software\Classes\$k")
        $key.SetValue("MUIVerb", $(if ($sb) { "Run in nAV sandbox" } else { "Scan with nAV" }))
        $key.SetValue("Icon", $ico)
        $key.SetValue("MultiSelectModel", "Single")
        if ($sb) { $key.SetValue("AppliesTo", $sandboxTypes) }
        $cmd = $key.CreateSubKey("command")
        $cmd.SetValue("", "`"$exe`" -I `"$app`" $(if ($sb) { '--sandbox' } else { '--scan' }) `"%1`"")
        $cmd.Close(); $key.Close()
    }
}

$StartLnk = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\nAV.lnk"
$DeskLnk  = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) "nAV.lnk"
$UninstKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\nAV"

if ($Uninstall) {
    Write-Host "Uninstalling nAV..."
    Stop-Agent
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-ContextMenu
    if ($FromSetup) { Stop-Transcript | Out-Null; exit }     # setup removes / replaces the files itself
    Remove-Item $StartLnk, $DeskLnk -Force -ErrorAction SilentlyContinue
    Remove-Item $UninstKey -Recurse -Force -ErrorAction SilentlyContinue
    Set-Location $env:TEMP
    if (Test-Path $Dest) { Remove-Item $Dest -Recurse -Force }
    Write-Host "Removed program files. Data (quarantine, signatures, logs) kept in $Data. WireGuard was left installed."
    Stop-Transcript | Out-Null
    Read-Host "Done. Press Enter to close"
    exit
}

Write-Host "Installing nAV to $Dest" -ForegroundColor Cyan
$py  = Join-Path $Dest "python\python.exe"
$pyw = Join-Path $Dest "python\nAV.exe"     # branded pythonw.exe: windowless, shows as "nAV" in Task Manager
if (-not $FromSetup) {
    $dll = Join-Path $Repo "build\Release\akesoav.dll"
    if (-not (Test-Path $dll)) { throw "Engine not built: $dll" }
    # Source Python = the interpreter used to build/test
    $srcPy = (& python -c "import sys,os; print(os.path.dirname(sys.executable))").Trim()
    if (-not (Test-Path (Join-Path $srcPy "python.exe"))) { throw "Python not found" }
    Stop-Agent
}

# 0. migrate an AkesoAV install (same product, old name)
if (Get-ScheduledTask -TaskName $OldTask -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $OldTask -Confirm:$false
    Write-Host "Removed old scheduled task '$OldTask'"
}
if ((Test-Path $OldData) -and -not (Test-Path $Data)) {
    Move-Item $OldData $Data
    $cfg = Join-Path $Data "config.json"
    if (Test-Path $cfg) {
        $t = [IO.File]::ReadAllText($cfg)
        $t = $t -replace '\\\\AkesoAV', '\\nAV'
        [IO.File]::WriteAllText($cfg, $t)
    }
    Write-Host "Migrated data (quarantine, signatures, settings, history) to $Data"
}
if (Test-Path $OldDest) {
    Remove-Item $OldDest -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Removed old program folder $OldDest"
}
if (-not $FromSetup) {
New-Item -ItemType Directory -Force -Path $Dest, "$Dest\bin" | Out-Null

# 1. private Python runtime (no user site-packages, not user-writable)
Write-Host "Copying Python runtime from $srcPy ..."
robocopy $srcPy "$Dest\python" /MIR /NFL /NDL /NJH /NJS /NP /XD __pycache__ | Out-Null
Write-Host "Installing agent dependencies into the private runtime..."
& $py -I -m ensurepip --default-pip | Out-Null      # the source Python may come without pip (no-op if present)
& $py -I -m pip install --disable-pip-version-check -q --no-warn-script-location pywin32 pystray pillow psutil pywebview
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
$Version = (Get-Content "$Repo\VERSION" -Raw).Trim()
& $py -I "$Repo\scripts\brand_exe.py" (Join-Path $Dest "python\pythonw.exe") $pyw "$Repo\gui\nav.ico" $Version
if ($LASTEXITCODE -ne 0) { throw "could not create nAV.exe" }

# 2. engine + agent + dashboard
Copy-Item "$Repo\build\Release\akesoav.dll" "$Dest\bin\" -Force
Copy-Item "$Repo\build\Release\akavscan.exe" "$Dest\bin\" -Force
foreach ($d in "agent", "gui", "config", "bindings\python") {
    robocopy (Join-Path $Repo $d) (Join-Path $Dest $d) /MIR /NFL /NDL /NJH /NJS /NP /XD __pycache__ data | Out-Null
}
Copy-Item "$Repo\LICENSE", "$Repo\VERSION" $Dest -Force -ErrorAction SilentlyContinue
Copy-Item "$Repo\install.ps1" $Dest -Force            # used by Apps &amp; Features -&gt; Uninstall
}

# 3. data folder: SYSTEM + Administrators full control, Users read-only.
#    Take ownership + reset children so they simply inherit, then lock the root.
New-Item -ItemType Directory -Force -Path $Data | Out-Null
& takeown /F $Data /R /A /D Y 2>&1 | Out-Null
& icacls $Data /reset /T /C /Q 2>&1 | Out-Null
& icacls $Data /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /C /Q | Out-Null
$vpnTunnels = Join-Path $Data "modules\vpn\tunnels"      # VPN private keys: admins/SYSTEM only
if (Test-Path $vpnTunnels) { & icacls $vpnTunnels /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /C /Q | Out-Null }

# 4. WireGuard - part of nAV (VPN module). Official MSI, Authenticode signer must be WireGuard LLC.
$wg = Join-Path $env:ProgramFiles "WireGuard\wireguard.exe"
if (Test-Path $wg) {
    Write-Host "WireGuard already installed"
} else {
    try {
        Write-Host "Downloading WireGuard..."
        $page = Invoke-WebRequest "https://download.wireguard.com/windows-client/" -UseBasicParsing
        $ver = [regex]::Matches($page.Content, 'wireguard-amd64-([0-9.]+)\.msi') | ForEach-Object { $_.Groups[1].Value } |
               Sort-Object { [version]$_ } -Unique | Select-Object -Last 1
        if (-not $ver) { throw "no installer found on download.wireguard.com" }
        $msi = Join-Path $env:TEMP "wireguard-amd64-$ver.msi"
        Invoke-WebRequest "https://download.wireguard.com/windows-client/wireguard-amd64-$ver.msi" -OutFile $msi -UseBasicParsing
        $sig = Get-AuthenticodeSignature -LiteralPath $msi
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '^CN=WireGuard LLC,') {
            throw "signature check failed: $($sig.Status) $($sig.SignerCertificate.Subject)"
        }
        $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart DO_NOT_LAUNCH=1" -Wait -PassThru
        if ($p.ExitCode -notin 0, 3010) { throw "msiexec exit code $($p.ExitCode)" }
        Remove-Item $msi -Force -ErrorAction SilentlyContinue
        Write-Host "WireGuard $ver installed (signature verified: WireGuard LLC)" -ForegroundColor Green
    } catch {
        Write-Host "WireGuard install failed: $_  (the VPN module retries when it starts)" -ForegroundColor Yellow
    }
}
# VPN module on by default (one time - later the user's own choice is kept)
$cfgPath = Join-Path $Data "config.json"
$marker  = Join-Path $Data ".vpn-default-on"
if (-not (Test-Path $marker)) {
    if (Test-Path $cfgPath) {
        & $py -I -c "import json,sys; p=sys.argv[1]; c=json.load(open(p,encoding='utf-8')); c.setdefault('modules',{}).setdefault('vpn',{})['enabled']=True; json.dump(c,open(p,'w',encoding='utf-8'),indent=1)" $cfgPath
    }
    New-Item -ItemType File -Path $marker -Force | Out-Null
}

# 5. scheduled task: elevated, at logon of this user, auto-restart on crash
$user = "$env:USERDOMAIN\$env:USERNAME"
$action    = New-ScheduledTaskAction -Execute $pyw -Argument "-I `"$Dest\agent\supervisor.py`" --boot" -WorkingDirectory $Dest
$trigger   = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
              -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
              -MultipleInstances IgnoreNew -StartWhenAvailable
$settings.Priority = 4
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Description "nAV real-time protection agent" -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Add-ContextMenu $pyw "$Dest\agent\app.py" (Join-Path $Dest "gui\nav.ico")

if ($FromSetup) {
    Remove-Item $UninstKey -Recurse -Force -ErrorAction SilentlyContinue   # entry from a script install; setup registers its own
    Stop-Transcript | Out-Null
    exit
}

# 6. Start Menu + Desktop shortcuts, Apps &amp; Features entry
$ico = Join-Path $Dest "gui\nav.ico"
$sh = New-Object -ComObject WScript.Shell
foreach ($l in $StartLnk, $DeskLnk) {
    $s = $sh.CreateShortcut($l)
    $s.TargetPath = $pyw
    $s.Arguments = "-I `"$Dest\agent\app.py`""
    $s.WorkingDirectory = $Dest
    $s.IconLocation = "$ico,0"
    $s.Description = "nAV - Personal Antivirus"
    $s.Save()
}
New-Item -Path $UninstKey -Force | Out-Null
$ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$vals = @{ DisplayName = "nAV"; Publisher = "nir-hl"; DisplayVersion = $Version; DisplayIcon = $ico;
           InstallLocation = $Dest; URLInfoAbout = "https://github.com/nirli-439/nAV";
           UninstallString = "`"$ps`" -NoProfile -ExecutionPolicy Bypass -File `"$Dest\install.ps1`" -Uninstall" }
foreach ($k in $vals.Keys) { Set-ItemProperty -Path $UninstKey -Name $k -Value $vals[$k] }
Set-ItemProperty -Path $UninstKey -Name NoModify -Value 1 -Type DWord
Set-ItemProperty -Path $UninstKey -Name NoRepair -Value 1 -Type DWord
Write-Host "Shortcuts created (Start Menu + Desktop), registered in Apps &amp; Features"

Start-Sleep -Seconds 8
try {
    $s = Invoke-RestMethod "http://127.0.0.1:8765/api/state" -TimeoutSec 10
    Write-Host ("Agent running. Elevated: {0}  Real-time: {1}  Watching: {2}" -f $s.admin, $s.realtime.active, ($s.realtime.watching -join ', ')) -ForegroundColor Green
} catch {
    Write-Host "Agent did not answer yet - check $Data\logs\agent.log" -ForegroundColor Yellow
}
Start-Process explorer.exe -ArgumentList "`"$StartLnk`""     # open the app un-elevated
Stop-Transcript | Out-Null
Write-Host "Installed. Log: $LogFile"
Start-Sleep -Seconds 3
