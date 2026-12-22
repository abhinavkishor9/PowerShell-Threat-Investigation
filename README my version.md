# PowerShell-Threat-Investigation
## Overview
### 1. Introduction

PowerShell is a powerful command-line shell and scripting language widely used for Windows administration, automation, configuration management, and troubleshooting.

Because PowerShell provides access to Windows APIs, system management interfaces, files, processes, registry settings, and network functionality, it can also be abused by attackers.

For SOC analysts and incident responders, investigating PowerShell activity requires more than identifying the execution of `powershell.exe` or `pwsh.exe`. The analyst must understand what was executed, how it was launched, which account executed it, and what activity followed.

### 2. Why Attackers Abuse PowerShell

PowerShell can be used for several malicious purposes:

- **Discovery:** Collecting information about users, processes, services, and the operating system.
- **Execution:** Running commands and scripts on compromised systems.
- **Download and execution:** Retrieving content from remote locations and executing it.
- **Persistence:** Supporting mechanisms that allow malicious activity to continue after a restart or logon.
- **Credential access:** Interacting with processes or system components to obtain sensitive information.
- **Evasion:** Using obfuscation, encoded commands, or reduced logging visibility.

These capabilities are not inherently malicious. They are also used by legitimate administrators and applications.

### 3. PowerShell Versions and Event Channels

Two commonly encountered PowerShell environments are:

| Environment | Executable | Typical Event Channel |
|---|---|---|
| Windows PowerShell 5.1 | `powershell.exe` | `Microsoft-Windows-PowerShell/Operational` |
| PowerShell 7 | `pwsh.exe` | `PowerShellCore/Operational`, when available |

The availability of an event channel depends on the installed environment and its configuration. Analysts should enumerate available channels rather than assume that a channel exists.

### 4. Important PowerShell Event IDs

| Event ID | Description |
|---|---|
| 400 | PowerShell engine startup |
| 403 | PowerShell engine shutdown |
| 4103 | Module logging |
| 4104 | Script Block Logging |
| 40961 | PowerShell console startup activity |

Event availability depends on the relevant logging configuration and environment.

### 5. Sysmon Process Creation Monitoring

Sysmon Event ID 1 records process creation information.

Useful fields include:

- Process image and executable path.
- Process ID.
- Parent process ID.
- Command line.
- User context.
- Process GUID.
- Parent process image.
- File hashes.

These fields help analysts reconstruct process ancestry and understand how PowerShell was launched.

For example:

```text
WmiPrvSE.exe
    └── powershell.exe
```

A PowerShell process launched by WMI under SYSTEM deserves contextual review, particularly when it repeatedly executes a script. However, process ancestry alone does not establish malicious behaviour.

### 6. PowerShell Command-Line Indicators

Certain command-line arguments and functions may warrant closer investigation:

| Indicator | Why It Matters |
|---|---|
| `-EncodedCommand` | May conceal the command being executed. |
| `-ExecutionPolicy Bypass` | Avoids normal execution-policy restrictions for that invocation. |
| `-WindowStyle Hidden` | May reduce visible execution. |
| `-NoProfile` | Starts without loading the user's PowerShell profile. |
| `DownloadString` | Can retrieve content from a remote location. |
| `Invoke-Expression` | Evaluates a supplied string as PowerShell code. |
| `FromBase64String` | Decodes Base64-encoded content. |

These are investigation indicators, not standalone proof of compromise.

### 7. PowerShell Logging

PowerShell provides multiple logging capabilities:

- **Module Logging:** Records pipeline execution details for configured modules.
- **Script Block Logging:** Records processed script blocks.
- **Transcription:** Records interactive PowerShell session input and output.

Logging configuration should be assessed before interpreting missing event records. An absent event may reflect logging configuration, channel availability, retention, query scope, or other collection limitations.

### 8. Investigation Approach

A structured PowerShell investigation should include:

1. Establish the endpoint and PowerShell environment.
2. Enumerate available event channels.
3. Review relevant logging policies.
4. Identify active PowerShell processes.
5. Collect PowerShell and Sysmon process telemetry.
6. Examine command lines and process ancestry.
7. Review available command history.
8. Validate telemetry with a controlled benign script.
9. Preserve evidence and calculate hashes.
10. Record findings, limitations, and follow-up requirements.

### 9. Evidence-Based Assessment

A SOC analyst should distinguish between:

- **Confirmed:** Directly supported by collected evidence.
- **Suspicious:** Behaviour that warrants additional investigation.
- **Plausible:** A possible explanation that has not been verified.
- **Not established:** A conclusion that cannot be supported by the available evidence.

For example, repeated SYSTEM-level PowerShell execution through WMI is a suspicious observation. It does not automatically prove that the endpoint is compromised.

### 10. Key Takeaway

Effective PowerShell threat investigation depends on correlating execution details, process ancestry, command-line arguments, account context, event telemetry, and script contents.

The goal is not to classify every PowerShell process as malicious. It is to identify unusual behaviour, preserve evidence, and establish whether the activity is legitimate or represents a security threat.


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

## Lab Objectives

### Primary Objectives

1. **Understand PowerShell execution behaviour**
   - Identify the installed PowerShell environment and distinguish Windows PowerShell 5.1 from PowerShell 7.
   - Understand why legitimate PowerShell activity can also be abused by attackers.

2. **Assess endpoint logging visibility**
   - Identify available PowerShell event channels.
   - Review Script Block Logging, Module Logging, and Transcription policy registry locations.
   - Recognise the limitations created by unavailable channels or missing telemetry.

3. **Investigate PowerShell processes**
   - Enumerate active PowerShell processes.
   - Examine executable paths, process IDs, parent process IDs, command lines, and execution context.

4. **Analyse process creation telemetry**
   - Collect and examine Sysmon Event ID 1.
   - Identify PowerShell process ancestry and unusual parent-child relationships.
   - Recognise recurring execution patterns and potentially suspicious command-line arguments.

5. **Review PowerShell activity records**
   - Collect available Windows PowerShell Operational events.
   - Review PowerShell command history.
   - Distinguish console startup records from script execution evidence.

6. **Validate telemetry through controlled execution**
   - Create and execute a harmless PowerShell script.
   - Verify its output.
   - Compare the execution result with available event telemetry.

7. **Preserve investigation evidence**
   - Organise collected artefacts.
   - Generate an evidence inventory.
   - Calculate SHA256 hashes to support integrity verification.

### Expected Learning Outcomes

By completing this lab, the analyst should be able to:

- Investigate PowerShell execution without assuming that every instance is malicious.
- Recognise suspicious execution contexts, including repeated WMI-launched processes.
- Interpret process creation events and command-line arguments.
- Understand the difference between successful script execution and available telemetry.
- Document evidence gaps and avoid unsupported conclusions.
- Identify appropriate follow-up actions for suspicious PowerShell activity.

## Lab Scenario

### Scenario

During routine endpoint monitoring, a SOC analyst is tasked with reviewing PowerShell activity on a Windows workstation.

PowerShell is frequently used by administrators and applications, making it difficult to identify suspicious behaviour based solely on process names. The analyst must therefore examine the execution context, command-line arguments, parent processes, and available event telemetry.

The investigation begins with baseline collection and an assessment of the endpoint's PowerShell logging configuration. Available Windows PowerShell event records and Sysmon process creation events are then collected and reviewed.

### Investigation Development

During the investigation, repeated Windows PowerShell 5.1 process launches are identified. The processes appear to originate from Windows Management Instrumentation Provider Host and execute under the SYSTEM account.

Their command line references a script located at:

```text
C:\WMIPermanentEventLab\Payload\wmi-payload.ps1
```

The repeated execution pattern and privileged context raise questions about the purpose and legitimacy of the activity.

The analyst must avoid immediately classifying the activity as malicious. The referenced script and the WMI configuration responsible for its execution require further examination.

A separate harmless PowerShell script is also created and executed to validate the collection process. Its output is successfully generated, although the corresponding selected telemetry exports remain empty.

### Analyst Responsibilities

The analyst is expected to:

- Establish the endpoint baseline and PowerShell environment.
- Identify available PowerShell event channels and logging settings.
- Review process creation records and execution context.
- Investigate recurring WMI-parented PowerShell activity.
- Validate a controlled PowerShell script execution.
- Preserve evidence and calculate SHA256 hashes.
- Document confirmed observations separately from assumptions.
- Identify the additional evidence required to determine whether the recurring activity is authorised.

### Expected Result

The investigation should produce a documented assessment of PowerShell activity on the endpoint, including the recurring WMI-launched executions and the limitations of the available telemetry.

The analyst is not expected to declare a confirmed compromise without sufficient evidence. The objective is to demonstrate a structured, evidence-driven approach to investigating potentially suspicious PowerShell behaviour.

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

