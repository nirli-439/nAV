# nAV agent

This is the user-mode protection service around the AkesoAV scan engine (`akesoav.dll`).
`install.ps1` copies it to `C:\Program Files\nAV` and runs it at logon as
the scheduled task **nAV Agent** (highest privileges, restarts on failure).

| Module | Role |
|---|---|
| main.py | Agent process: single instance, tray icon, wires everything together |
| pool.py / scanworker.py | Crash-isolated scan worker processes, connected over an authenticated pipe (the key is passed on stdin) |
| realtime.py | Watches folders with ReadDirectoryChangesW, scans new or changed files, detects USB drives |
| procmon.py | Scans each new process's executable, plus script paths on interpreter command lines; kills the process on a hit |
| driverclient.py | Answers the kernel minifilter's pre-execution scan requests (see ../driver) |
| actions.py | Quarantine (AES-GCM vault), kill, allowlist, notifications |
| jobs.py | Manual, quick, full and USB scans, plus the scheduler (quick daily, full weekly, signature updates every 6 h) |
| updater.py / sigbuild.py | Download YARA Forge, VirusShare and MalwareBazaar, validate the rules, build a versioned .akavdb |
| web.py | Dashboard and API on http://127.0.0.1:8765 (POST requests need the header `X-Akeso: 1`) |
| modules/soc.py, soctools.py | SOC Analyst: runs `claude -p` with the user's Claude login for triage, hunts and briefs. Claude gets only nAV's read-only tools (`POST /mcp`, one-time token) and proposes; quarantine and allow need a click |
| exclusions.py | Your exclusions (folder, drive, file, file type, pattern) per scope: scans, real-time or both; refuses the riskiest, alerts on ones added outside nAV |
| modules/winsec.py | Windows Security: firewall, Windows Update, UAC, Secure Boot, test signing, memory integrity, BitLocker, SmartScreen, macros, PowerShell, USB, restore points; Baseline / Hardened / Strict alignment score; alerts when a check gets worse; read-only except creating a restore point |
| modules/changes.py | Change Tracker: snapshots of tasks, services, drivers, startup folders, WMI subscriptions, administrators and inbound firewall rules, compared every minute and across restarts; rates what is new |
| reputation.py | VirusTotal lookups by SHA-256 (never uploads), cached, within the free plan's limits; key in Settings or `reputation.virustotal_key` |
| modules/socfix.py | The fixes the SOC Analyst may propose: typed actions, checked and described by nAV from the live system, carried out only after a click, undoable where possible |
| deelevate.py | Starts a program without the agent's administrator rights (used for Claude Code, which lives in the user's profile) |
| store.py | SQLite: events, scans, allowlist, counters |

Data lives in `C:\ProgramData\nAV` (signatures, quarantine, logs, `config.json`,
and `custom\` for your own `.yar` files or hash lists). Set `AKAV_DATA` to use another folder.

**MalwareBazaar:** get a free Auth-Key at https://auth.abuse.ch/. Then paste it in
Dashboard → Settings → *MalwareBazaar Auth-Key*, or set
`signatures.malwarebazaar_auth_key` in config.json.

**Self-test:** a file that starts with `# AKESO-YARA-SELFTEST-7f3a` (the marker must be in
the first 64 bytes) is detected as `Akeso_SelfTest_YARA`.

Run it for development: `AKAV_DATA=<scratch dir> python agent/main.py --no-tray --no-browser`
