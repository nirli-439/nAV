<p align="center">
  <img src="gui/nav.png" width="120" alt="nAV logo">
</p>

<h1 align="center">nAV</h1>

<p align="center">
  <b>A personal antivirus and security suite for Windows</b><br>
  Real-time protection, safe browsing, firewall control, ransomware defense and more - in one simple app.
</p>

<p align="center">
  <a href="https://github.com/nirli-439/nAV/releases/latest"><b>⬇ Download the latest version</b></a>
</p>

![nAV overview](docs/screenshots/overview.png)

## What it does

- 🛡 **Real-time protection** - checks files and programs the moment they appear or start, and stops known malware before it can run.
- 🕵 **SOC Analyst** - Claude investigates alerts, hunts for what scanners miss, writes a daily brief and prepares fixes you apply with one click. Optional; uses Claude Code and your own Claude login.
- 🚫 **Exclusions** - leave folders, drives, files, file types or patterns out of scans, real-time watching, or both (Settings → Exclusions). The riskiest ones (the Windows drive, your user folder) are refused, and an exclusion that appears without going through nAV raises an alert.
- 🪟 **Windows Security** - checks what Windows Security Center would show (firewall, updates, UAC, Secure Boot, memory integrity, BitLocker, SmartScreen and more), scores the PC against Baseline, Hardened or Strict profiles, and alerts when something gets worse. Windows only lets Microsoft-approved vendors register there, so nAV shows its own view.
- 🧾 **Change Tracker** - tells you when a new task, service, driver, startup item, administrator or open firewall rule appears, even if it happened while nAV was off.
- 🔎 **File reputation** - asks 70+ antivirus engines (VirusTotal) about unknown files. Optional, with your own free key; only the file's fingerprint is sent.
- 🌐 **Web protection** - blocks dangerous, phishing and scam websites in every browser and app.
- 🔥 **Firewall** - keeps Windows Firewall on, shows which programs are open to the network and fixes risky settings in one click.
- 🔒 **Ransomware protection** - catches mass file encryption, freezes the program doing it and keeps recovery snapshots.
- 📦 **Software & updates** - finds outdated programs with known security holes and updates them for you.
- 🪪 **Identity protection** - tells you if your e-mail shows up in a data breach and checks passwords safely.
- 👁 **Privacy controls** - turns off Windows tracking and advertising features.
- 🧰 **System tools** - one-click network repair, system file check and handy Windows settings.
- 🔑 **VPN** - built-in WireGuard VPN with a kill switch.
- 🎚 **Protection levels** - pick Normal, Hardcore or Pentagon and nAV sets everything for you.

nAV updates itself and its threat signatures automatically.

## Screenshots

| | |
|---|---|
| ![All protection](docs/screenshots/protection.png) | ![Scan](docs/screenshots/scan.png) |
| ![System tools](docs/screenshots/tools.png) | ![Ransomware protection](docs/screenshots/ransomware.png) |

## Install

1. Download **nAV-Setup.exe** from the [latest release](https://github.com/nirli-439/nAV/releases/latest).
2. Run it and follow the steps.
3. nAV starts with Windows and shows a shield in the system tray - open it from there or from the Start menu.

Requires Windows 10 or 11 (64-bit).

## Credits

nAV is made by **nir-hl**. Its scan engine comes from [AkesoAV](https://github.com/derekxmartin/AkesoAV) by Derek Martin (MIT).
Threat data from YARA Forge, VirusShare, abuse.ch, HaGeZi and Phishing Army. VPN by [WireGuard](https://www.wireguard.com/).

<sub>Developers: building from source, the agent and the scan engine are documented in [docs/ENGINE.md](docs/ENGINE.md), [agent/README.md](agent/README.md) and [driver/README.md](driver/README.md).</sub>
