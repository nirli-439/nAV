# One-shot: runs at the first logon after test signing was enabled, installs the driver, then removes its own task.
$log = "C:\ProgramData\nAV\logs\driver-install.log"
Start-Transcript -Path $log -Append | Out-Null
try { & (Join-Path $PSScriptRoot "install-driver.ps1") } catch { Write-Host "ERROR: $_" }
finally {
    Unregister-ScheduledTask -TaskName "AkesoAV Driver Setup" -Confirm:$false -ErrorAction SilentlyContinue
    Stop-Transcript | Out-Null
}
