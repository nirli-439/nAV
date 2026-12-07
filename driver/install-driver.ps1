<#
  nAVFlt minifilter installer (pre-execution blocking for nAV).

  The driver is test-signed with a local certificate, so Windows must be in
  TEST-SIGNING mode (Secure Boot must be off - it is off on this PC).

    install-driver.ps1 -EnableTestSigning   # one-time: turns test signing on (reboot required)
    install-driver.ps1                      # sign + install + load the driver, restart the agent
    install-driver.ps1 -Uninstall           # unload + remove the driver
    install-driver.ps1 -DisableTestSigning  # after uninstalling, turn test signing off again
#>
param([switch]$EnableTestSigning, [switch]$DisableTestSigning, [switch]$Uninstall)
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    $a = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`""
    foreach ($s in "EnableTestSigning", "DisableTestSigning", "Uninstall") { if ((Get-Variable $s).Value) { $a += " -$s" } }
    Start-Process powershell -ArgumentList $a -Verb RunAs
    exit
}
$Here    = Split-Path -Parent $PSCommandPath
$Sys     = Join-Path $Here "out\navflt.sys"
$Target  = Join-Path $env:SystemRoot "System32\drivers\navflt.sys"
$Svc     = "nAVFlt"
$Alt     = "328731"          # FSFilter Anti-Virus load order group range (320000-329999)
$CertCN  = "CN=nAV Test Driver Signing"
$SignTool = Join-Path ([Environment]::GetFolderPath("ProgramFilesX86")) "Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe"

function Test-TestSigning { (bcdedit /enum "{current}") -match "testsigning\s+Yes" }

if ($EnableTestSigning) {
    bcdedit /set testsigning on
    Write-Host "Test signing enabled. REBOOT, then run install-driver.ps1 again." -ForegroundColor Yellow
    return
}
if ($DisableTestSigning) {
    bcdedit /set testsigning off
    Write-Host "Test signing disabled (takes effect after reboot)." -ForegroundColor Yellow
    return
}
if ($Uninstall) {
    cmd /c "fltmc unload $Svc >nul 2>&1"
    sc.exe delete $Svc | Out-Null
    Remove-Item $Target -Force -ErrorAction SilentlyContinue
    Write-Host "nAVFlt removed." -ForegroundColor Green
    return
}

if (-not (Test-TestSigning)) {
    Write-Host "Windows is not in test-signing mode. Run:  install-driver.ps1 -EnableTestSigning  and reboot." -ForegroundColor Red
    return
}
if (-not (Test-Path $Sys)) { throw "Driver not built: $Sys (run driver\build.cmd)" }

# 1. local code-signing certificate (trusted on this machine only)
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $CertCN } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $CertCN -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddYears(5)
    $cer = Join-Path $env:TEMP "nav-driver.cer"
    Export-Certificate -Cert $cert -FilePath $cer | Out-Null
    Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
}

# 2. sign + copy
cmd /c "fltmc unload $Svc >nul 2>&1"
& $SignTool sign /fd SHA256 /sha1 $cert.Thumbprint /sm /s My $Sys
if ($LASTEXITCODE -ne 0) { throw "signtool failed" }
Copy-Item $Sys $Target -Force

# 3. service + minifilter instance registration
if (-not (Get-Service $Svc -ErrorAction SilentlyContinue)) {
    sc.exe create $Svc type= filesys start= demand binPath= "System32\drivers\navflt.sys" group= "FSFilter Anti-Virus" depend= FltMgr DisplayName= "nAV Minifilter" | Out-Null
}
$key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Svc"
New-Item "$key\Instances\nAVFlt Instance" -Force | Out-Null
Set-ItemProperty "$key\Instances" -Name DefaultInstance -Value "nAVFlt Instance"
Set-ItemProperty "$key\Instances\nAVFlt Instance" -Name Altitude -Value $Alt
Set-ItemProperty "$key\Instances\nAVFlt Instance" -Name Flags -Value 0 -Type DWord
Set-ItemProperty $key -Name SupportedFeatures -Value 3 -Type DWord

# 4. load now; start automatically on boot once it loaded fine
fltmc load $Svc
if ($LASTEXITCODE -ne 0) { throw "fltmc load failed ($LASTEXITCODE)" }
sc.exe config $Svc start= auto | Out-Null
fltmc filters | Select-String -Pattern "Filter Name|nAVFlt"

# 5. restart the agent so it connects to the port
Stop-ScheduledTask -TaskName "nAV Agent" -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name like 'python%' or Name = 'nAV.exe'" | Where-Object { $_.CommandLine -match 'agent[\\/](main|scanworker)\.py' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-ScheduledTask -TaskName "nAV Agent" -ErrorAction SilentlyContinue
Write-Host "nAVFlt installed and loaded. The dashboard shows 'Kernel minifilter: connected' within ~15 s." -ForegroundColor Green
