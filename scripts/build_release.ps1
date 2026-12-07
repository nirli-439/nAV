<#
  Builds the nAV installer: dist\nAV-Setup-<version>.exe
  Needs: the engine built (build\Release), Python 3 with tkinter on PATH, Inno Setup 6.
  Usage:  powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1 [-Version 0.7.0]   (default: VERSION file)
#>
param([string]$Version)
$ErrorActionPreference = "Stop"
$Repo  = Split-Path -Parent $PSScriptRoot
if (-not $Version) { $Version = (Get-Content "$Repo\VERSION" -Raw).Trim() }
$Stage = Join-Path $Repo "dist\stage"
$q = "/NFL", "/NDL", "/NJH", "/NJS", "/NP"

foreach ($f in "akesoav.dll", "akavscan.exe") {
    if (-not (Test-Path "$Repo\build\Release\$f")) { throw "Engine not built: build\Release\$f" }
}
if (Test-Path $Stage) { Remove-Item $Stage -Recurse -Force }

# 1. clean private Python runtime: the interpreter without its site-packages, then only our deps
$srcPy = (& python -c "import sys,os; print(os.path.dirname(sys.executable))").Trim()
Write-Host "Python runtime from $srcPy"
robocopy $srcPy "$Stage\python" /E /XD __pycache__ site-packages Scripts /XF *.pyc @q | Out-Null
if ($LASTEXITCODE -ge 8) { throw "robocopy python failed" }
$py = "$Stage\python\python.exe"
& $py -I -m ensurepip --default-pip | Out-Null
& $py -I -m pip install --disable-pip-version-check -q --no-warn-script-location pywin32 pystray pillow psutil pywebview
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
& $py -I "$Repo\scripts\brand_exe.py" "$Stage\python\pythonw.exe" "$Stage\python\nAV.exe" "$Repo\gui\nav.ico" $Version
if ($LASTEXITCODE -ne 0) { throw "could not create nAV.exe" }
Get-ChildItem "$Stage\python" -Recurse -Directory -Filter __pycache__ | Remove-Item -Recurse -Force

# 2. engine + agent + dashboard (same layout as C:\Program Files\nAV)
New-Item -ItemType Directory -Force "$Stage\bin" | Out-Null
Copy-Item "$Repo\build\Release\akesoav.dll", "$Repo\build\Release\akavscan.exe" "$Stage\bin\"
foreach ($d in "agent", "gui", "config", "bindings\python") {
    robocopy "$Repo\$d" "$Stage\$d" /E /XD __pycache__ data @q | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy $d failed" }
}
Copy-Item "$Repo\LICENSE", "$Repo\install.ps1" $Stage
Set-Content "$Stage\VERSION" $Version -Encoding ascii     # read by the agent (version shown + self-update)

# 3. compile the installer
$iscc = @((Get-Command iscc.exe -ErrorAction SilentlyContinue).Source,
          "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
          "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) { throw "Inno Setup 6 not found (winget install JRSoftware.InnoSetup)" }
& $iscc /Q "/DAppVersion=$Version" "/DStage=$Stage" "/O$Repo\dist" "$Repo\installer\nAV.iss"
if ($LASTEXITCODE -ne 0) { throw "ISCC failed" }
Write-Host "Built $Repo\dist\nAV-Setup-$Version.exe" -ForegroundColor Green
