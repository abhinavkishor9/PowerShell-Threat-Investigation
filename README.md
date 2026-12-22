# PowerShell Threat Investigation
## Overview

This lab focuses on investigating PowerShell execution from an endpoint security and DFIR perspective. PowerShell is a legitimate Windows administration and automation tool, but it can also be abused for reconnaissance, execution, persistence, and other attacker activities.

The investigation examined PowerShell process activity, command-line arguments, available event channels, logging policy configuration, Sysmon process creation telemetry, and a controlled PowerShell script execution.

An important finding was the repeated execution of Windows PowerShell 5.1 through Windows Management Instrumentation Provider Host (`WmiPrvSE.exe`).

## Lab Environment

| Component | Details |
|---|---|
| Hostname | DESKTOP-9MMM37V |
| Operating System | Windows 10 Pro |
| OS Build | 26300 |
| PowerShell Version | 7.7.1 |
| Sysmon | 15.21 |
| Sysmon Service | Running |
| Wazuh Agent | Running |
| Microsoft Defender Service | Running |
| Workspace | `C:\EPP-EDR-Labs\Step03-Lab03` |
| Investigation Date | 22 December 2026 |

## Investigation Scope

The investigation covered:

- PowerShell version and host baseline collection.
- PowerShell event channel availability and status.
- Script Block Logging, Module Logging, and Transcription policy registry checks.
- Active PowerShell process enumeration.
- Windows PowerShell Operational event collection.
- Sysmon Event ID 1 process creation analysis.
- PowerShell command history review.
- Controlled PowerShell script creation and execution.
- Evidence inventory and SHA256 integrity verification.

## Key Findings

### 1. PowerShell Logging Configuration

The following channel was available and enabled:

`Microsoft-Windows-PowerShell/Operational`

The `PowerShellCore/Operational` channel was not present on the system. An attempted query returned:

`The specified channel could not be found.`

The following policy registry keys were not found:

- ScriptBlockLogging
- ModuleLogging
- Transcription

Their absence means the corresponding policy settings were not found at the inspected registry locations. It does not independently establish the complete logging configuration.

### 2. Windows PowerShell Event Activity

A total of 149 Windows PowerShell Operational records were collected.

All 149 records were Event ID 40961, indicating PowerShell console startup activity.

The records appeared at approximately five-second intervals between 07:40:49 and 07:53:41.

### 3. Recurring WMI-Triggered PowerShell Activity

Sysmon Event ID 1 provided an important investigation lead.

A total of 107 PowerShell-related process creation records were collected:

- 106 recurring Windows PowerShell 5.1 executions.
- 1 execution of `wevtutil.exe` associated with checking the PowerShell Core event channel.

The recurring PowerShell process used:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"
```

Observed process characteristics:

| Field | Observed Value |
|---|---|
| Executable | `powershell.exe` |
| Version | Windows PowerShell 5.1 |
| User | `NT AUTHORITY\SYSTEM` |
| Integrity Level | System |
| Parent Process | `WmiPrvSE.exe` |
| Parent PID | 6832 |
| Execution Pattern | Approximately every 5 seconds |
| SHA256 | `95CE2ACBC6CD9D7F4A22759D39A8D40FC2A53CEEECF068EF856849F0D2076961` |

The repeated execution, SYSTEM context, WMI parent process, and execution-policy bypass option warrant further investigation.

However, the script contents, WMI subscription configuration, and authorisation of the activity were not established in this lab.

### 4. Controlled PowerShell Execution

A benign script named `lab03-test.ps1` was created and executed.

The script collected:

- Hostname.
- Current username.
- First ten running services.
- First ten running processes.

The script executed successfully and generated `lab03-output.txt`.

**SHA256:**

```text
37BFBAA7F2C6D0D4F29DE88EE1F9126B9A0EF90B090A2803FE909E555AD1D8F1
```

The corresponding PowerShell script event and Sysmon script-process output files were empty. Therefore, successful script execution was confirmed through its output artifact, but matching telemetry for this controlled script was not established.

## Investigation Limitations

- PowerShell Core Operational was unavailable.
- Script Block Logging, Module Logging, and Transcription policy keys were not found at the inspected locations.
- No matching records were obtained in the controlled script telemetry exports.
- The contents and purpose of `wmi-payload.ps1` were not examined.
- The WMI permanent event subscription responsible for the recurring activity was not established.
- No malware classification or compromise determination was made.

## Evidence Structure

```text
Step03-Lab03/
│
├── evidence/
│   ├── baseline/
│   ├── powershell-processes/
│   ├── event-logs/
│   ├── script-analysis/
│   └── controlled-test/
│
├── analysis/
├── logs/
└── reports/
```

## Skills Demonstrated

- Windows PowerShell investigation.
- Sysmon Event ID 1 analysis.
- Process ancestry investigation.
- Command-line and execution-context analysis.
- Windows event log collection.
- PowerShell logging configuration assessment.
- Controlled script execution.
- Evidence collection and SHA256 verification.
- Distinguishing suspicious indicators from confirmed malicious activity.

## Conclusion

This investigation demonstrated why PowerShell activity must be assessed using execution context, parent processes, command-line arguments, user privileges, frequency, and available telemetry rather than executable names alone.

The recurring WMI-launched PowerShell activity was the primary investigation lead. Further analysis of the referenced script and WMI permanent event subscriptions would be required to establish its purpose and legitimacy.
