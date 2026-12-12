# Heirloom


<p align="center">
  <b>Windows Privilege Escalation Research Tool</b>
  <br>
  Abuse inherited process handles to explore privileged process creation.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows-0078D4?logo=windows&logoColor=white" alt="Windows">
  <img src="https://img.shields.io/badge/Language-PowerShell-5391FE?logo=powershell&logoColor=white" alt="PowerShell">
  <img src="https://img.shields.io/badge/License-MIT-green?logo=opensourceinitiative&logoColor=white" alt="MIT License">
</p>

---

## Overview

Heirloom is a lightweight PowerShell PoC that demonstrates Windows privilege escalation through inherited privileged process handles and parent process manipulation.

## How It Works

```mermaid
flowchart TD
    A["SYSTEM Process"] -->|"Inheritable Handle"| B["Medium Integrity Child"]
    B -->|"PROCESS_DUP_HANDLE"| C["Handle Enumeration"]
    C --> D["DuplicateHandle"]
    D --> E["Parent Process Attribute"]
    E --> F["CreateProcess"]
    F --> G["SYSTEM Context"]
    
    style A fill:#8b0000,color:#fff
    style G fill:#166534,color:#fff
```

## Usage

```powershell
# Load
. .\Invoke-Heirloom.ps1

# Interactive shell
Invoke-Heirloom -SourcePid 1234

# Execute a command
Invoke-Heirloom -SourcePid 1234 -Command "cmd.exe"
```

| Parameter   | Description                             |
| ----------- | --------------------------------------- |
| `SourcePid` | PID containing the inherited handle     |
| `Command`   | Command to execute (default: `cmd.exe`) |

## Requirements

- Windows 10 / Windows Server 2016+
- PowerShell 5.1+
- An accessible inherited privileged process handle.

## Detection

Monitor suspicious cross-process handle duplication, unexpected parent process attributes, and unusual SYSTEM process creation chains.

## Disclaimer

For authorized security research, penetration testing, and Red Team engagements only.

Use only on systems for which you have explicit authorization and within the approved engagement scope.

## Credits

Inspired by Windows parent process manipulation research, including Didier Stevens' SelectMyParent.

## License

[MIT License](LICENSE)
