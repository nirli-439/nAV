# nAVFlt — kernel minifilter (pre-execution blocking)

nAVFlt is a small file-system minifilter. When any process maps a file as an
executable image, the driver hooks `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`
and asks the nAV agent for a verdict over the `\nAVFltPort` filter port.

- **Block:** the agent finds a signature or YARA hit that is not allowlisted. The
  driver then fails the mapping with `STATUS_ACCESS_DENIED`, so the program never starts.
- **Allow:** the file is clean, the hit is heuristic only (alert only), the file is
  in System32, SysWOW64, WinSxS or the agent's own folder, or the verdict is cached.
- **Fail-open:** if the agent does not answer within 3 s, or is not running, the
  driver allows the file. The system never hangs on the AV.

Only an elevated process (Administrators or SYSTEM) can connect to the port.

## Build

```
driver\build.cmd      -> driver\out\navflt.sys
driver\analyze.cmd    (optional /analyze run)
```
Requires VS 2022 Build Tools and the WDK NuGet package, extracted to `..\wdk\pkg\c`.

## Install

The driver is signed with a self-made certificate, so Windows must be in
**test-signing mode**. Test signing needs Secure Boot off (it is off on this PC).
While test signing is on, the desktop shows a "Test Mode" watermark.

```powershell
.\install-driver.ps1 -EnableTestSigning   # one time, then reboot
.\install-driver.ps1                      # sign, install, load; restarts the agent
.\install-driver.ps1 -Uninstall
.\install-driver.ps1 -DisableTestSigning  # after uninstalling; reboot
```

The dashboard's *Components* table shows "Kernel minifilter: connected", with its
request and blocked counts. You can also check from the command line with `fltmc filters`,
which should list nAVFlt at altitude 328731.

## Notes / limits

- Test-signed drivers are for personal use. Distributing the driver would require
  an EV certificate and Microsoft attestation signing.
- The driver only watches image mappings (executables and DLLs). Scripts and documents
  are handled by the user-mode real-time watcher and the process monitor.
- If the driver ever causes trouble, boot into Safe Mode and run
  `sc config nAVFlt start= disabled`, or run `install-driver.ps1 -Uninstall`.
