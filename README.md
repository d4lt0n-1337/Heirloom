# Heirloom

<p align="center">
  <img src="https://raw.githubusercontent.com/d4lt0n-1337/Heirloom/refs/heads/main/9f8b7376-7f19-4d88-8849-602719d4cfa4.png" alt="cover">

  <strong>Windows Privilege Escalation Research PoC</strong><br>
  Process Handle Abuse &amp; Parent PID Spoofing
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows-0078D4?logo=windows&logoColor=white" alt="Windows">
  <img src="https://img.shields.io/badge/Language-PowerShell-5391FE?logo=powershell&logoColor=white" alt="PowerShell">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License">
</p>

## Overview

Heirloom is a PowerShell research PoC that explores Windows process handle abuse and parent process spoofing.

It demonstrates how an accessible process handle may be duplicated and used with the `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` creation attribute.

## Required Conditions

For this technique to work, several conditions must be met:

- **Suitable Handle:** The source process must contain a handle referencing a suitable Process object.
- **Handle Availability:** The handle must be inherited or otherwise accessible within the source process.
- **Duplication Access:** The caller must have sufficient access to the source process, including `PROCESS_DUP_HANDLE`.
- **Required Handle Rights:** The duplicated handle must include the `PROCESS_CREATE_PROCESS` access right.
- **Process Creation Constraints:** The referenced process and its security context must be suitable for use as the new process's parent, and Windows must permit the requested process creation.

Meeting these conditions does not guarantee success. Windows security controls, access restrictions, and process-specific constraints may still prevent execution.

## Execution Flow

```mermaid
flowchart TD
    A["Select Source Process"] --> B["Enumerate Process Handles"]
    B --> C["Identify Candidate Handle"]
    C --> D["Open Source Process"]
    D --> E["Duplicate Handle"]
    E --> F["Configure Parent Process Attribute"]
    F --> G["Attempt Process Creation"]
```

## Usage

Load the script into the current PowerShell session:

```powershell
. .\Heirloom.ps1
```

```powershell
Invoke-Heirloom -SourcePid <PID> -Command "cmd.exe"
```

View the available command documentation:

```powershell
Get-Help Invoke-Heirloom -Full
```

## Technical Notes

- Handle discovery currently relies on implementation-specific assumptions, including a fixed Object Type Index.
- The PoC does not fully verify whether a discovered handle was inherited or independently available.
- A candidate handle is not necessarily a valid or suitable parent process handle.
- Behavior may vary across Windows versions and security configurations.

This project is a research PoC, not a production-ready privilege escalation tool.

## Disclaimer

Developed by **D4LT0N** for educational purposes and authorized security research.

Use only on systems where you have explicit authorization.

## License

This project is licensed under the [MIT License](LICENSE).
