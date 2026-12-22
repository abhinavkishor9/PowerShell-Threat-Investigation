# Investigation Notes – PowerShell Threat Investigation

## 1. Investigation Details

| Field | Details |
|---|---|
| Lab | Step 03 – Lab 03 |
| Investigation | PowerShell Threat Investigation |
| Date | 22 December 2026 |
| Hostname | DESKTOP-9MMM37V |
| Operating System | Windows 10 Pro |
| OS Build | 26300 |
| PowerShell | 7.7.1 |
| Workspace | `C:\EPP-EDR-Labs\Step03-Lab03` |
| Start Time | 07:40:49 |
| End Time | 08:09:19 |
| Duration | 28 minutes, 29.816 seconds |

## 2. Investigation Objectives

The investigation aimed to understand PowerShell execution on the endpoint, determine which logging sources were available, review process creation activity, and validate telemetry using a harmless controlled script.

The investigation also examined command-line characteristics and process ancestry to identify activity requiring further review.

## 3. Baseline Collection

The following information was collected:

- Hostname and operating system information.
- PowerShell version.
- Current user context.
- Security service status.
- PowerShell event channel availability.
- PowerShell logging policy registry locations.

### Security Service Status

| Service | Status | Startup Type |
|---|---|---|
| Sysmon64 | Running | Automatic |
| WazuhSvc | Running | Automatic |
| WinDefend | Running | Automatic |

### PowerShell Version

```text
PowerShell 7.7.1
PSEdition: Core
```

## 4. PowerShell Logging Assessment

### Available Event Channel

```text
Microsoft-Windows-PowerShell/Operational
```

Observed status:

- Enabled: True
- Record count during initial channel inventory: 39,106
- Maximum size: 15 MB
- Log mode: Circular

The channel record count was observed during baseline collection and should not be treated as the number of events collected during the investigation window.

### Unavailable Event Channel

```text
PowerShellCore/Operational
```

The channel was not found on the endpoint.

The following command returned an error:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = "PowerShellCore/Operational"
    StartTime = $StartTime
}
```

The channel was subsequently checked using:

```powershell
wevtutil.exe gl "PowerShellCore/Operational"
```

Result:

```text
The specified channel could not be found.
```

The conditional collection check confirmed that the channel was unavailable.

### Policy Registry Checks

The following locations were inspected:

```text
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription
```

All three policy keys were not found.

No logging policy was changed during the investigation.

## 5. Active PowerShell Process Review

One active PowerShell 7 process was identified during the process inventory.

| Field | Value |
|---|---|
| Process | pwsh.exe |
| PID | 5488 |
| Parent PID | 11964 |
| Executable | PowerShell 7.7.1 |
| Creation Time | 07:39:19 |

The process inventory was exported to:

```text
evidence\powershell-processes\active-powershell-processes.csv
```

## 6. Windows PowerShell Event Analysis

The Windows PowerShell Operational channel returned 149 records during the collection window.

Event summary:

| Event ID | Count | Description |
|---|---:|---|
| 40961 | 149 | PowerShell console startup activity |

The records appeared approximately every five seconds between 07:40:49 and 07:53:41.

The event records establish repeated console startup activity. They do not, by themselves, establish the purpose or cause of each startup.

## 7. Sysmon Process Creation Analysis

Sysmon Event ID 1 was queried for PowerShell-related process creation activity.

A total of 107 records were collected between 07:40:54 and 07:55:56.

### Recurring PowerShell Execution

106 records showed repeated execution of Windows PowerShell 5.1.

Observed command line:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"
```

Observed execution context:

| Field | Value |
|---|---|
| Process | powershell.exe |
| Image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| User | NT AUTHORITY\SYSTEM |
| Integrity | System |
| Parent | WmiPrvSE.exe |
| Parent PID | 6832 |
| Parent Command | `C:\WINDOWS\system32\wbem\wmiprvse.exe -Embedding` |
| Frequency | Approximately every five seconds |

SHA256:

```text
95CE2ACBC6CD9D7F4A22759D39A8D40FC2A53CEEECF068EF856849F0D2076961
```

The same process image, command line, parent process, user context, and hash were observed across the recurring records.

### Additional Process Creation Record

One record showed an execution of:

```text
wevtutil.exe gl PowerShellCore/Operational
```

This execution was associated with the interactive channel availability check performed during the investigation.

### Assessment

The recurring PowerShell execution is the primary investigation lead.

The following characteristics warrant further review:

- Repeated execution at approximately five-second intervals.
- Execution through `WmiPrvSE.exe`.
- SYSTEM-level execution context.
- Use of `-ExecutionPolicy Bypass`.
- Reference to a script under `C:\WMIPermanentEventLab\Payload\`.

These characteristics are suspicious in combination, but none independently proves malicious activity.

The investigation did not establish whether the activity was authorised, what the script contained, or which WMI subscription triggered it.

## 8. Controlled Script Execution

A harmless script was created:

```text
evidence\controlled-test\lab03-test.ps1
```

The script collected basic endpoint information:

- Hostname.
- Username.
- Ten running services.
- Ten running processes.

The script was executed successfully.

Execution time:

```text
22 December 2026 08:06:06
```

Output file:

```text
evidence\controlled-test\lab03-output.txt
```

The output confirmed:

```text
Hostname: DESKTOP-9MMM37V
User: Dell
```

The output also contained the requested service and process information.

### Script Integrity

SHA256:

```text
37BFBAA7F2C6D0D4F29DE88EE1F9126B9A0EF90B090A2803FE909E555AD1D8F1
```

### Telemetry Validation

The following exports were empty:

```text
powershell-script-events.csv
sysmon-script-process-events.csv
```

Therefore:

- Script execution was confirmed through the output artifact.
- Matching PowerShell script telemetry was not obtained.
- Matching Sysmon process telemetry for the controlled script was not obtained in the selected export.

An empty export must not be interpreted as proof that the script did not execute.

## 9. Command History Review

The PowerShell command history was exported to:

```text
evidence\powershell-processes\powershell-command-history.txt
```

The collected history file was approximately 700 KB and included commands from earlier SOC/DFIR activities as well as the current lab.

The history provides useful investigative context, but it is not a complete or authoritative record of all PowerShell activity on the endpoint.

The raw history file should be reviewed and sanitised before any public repository upload.

## 10. Evidence Integrity

The investigation generated:

```text
reports\evidence-inventory.csv
reports\evidence-hashes.csv
```

SHA256 hashes were generated for the collected evidence files.

The controlled script hash was recorded separately in:

```text
evidence\controlled-test\script-hash.csv
```

The empty telemetry exports had the SHA256 value:

```text
E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855
```

This is the SHA256 hash of an empty file.

## 11. Findings and Assessment

| Finding | Assessment |
|---|---|
| Windows PowerShell Operational channel enabled | Confirmed |
| PowerShell Core Operational channel unavailable | Confirmed |
| Three inspected PowerShell policy keys not found | Confirmed |
| 149 Event ID 40961 records collected | Confirmed |
| 106 recurring WMI-parented PowerShell executions | Confirmed |
| SYSTEM execution context | Confirmed |
| Execution-policy bypass argument present | Confirmed |
| Controlled script executed and generated output | Confirmed |
| Matching controlled script telemetry exported | Not established |
| WMI permanent event subscription responsible | Not established |
| Referenced script is malicious | Not established |
| Activity is authorised | Not established |

## 12. Recommended Follow-up Investigation

The next investigation should focus on the WMI activity rather than treating the PowerShell executable itself as the threat.

Recommended evidence to examine:

1. Inspect `C:\WMIPermanentEventLab\Payload\wmi-payload.ps1`.
2. Calculate and record the referenced script's SHA256 hash.
3. Review WMI permanent event filters, consumers, and filter-to-consumer bindings.
4. Correlate the WMI subscription details with the observed process execution pattern.
5. Review the script's behaviour and any associated file, registry, or network activity.
6. Establish whether the activity is expected and authorised.

No WMI subscription or referenced script was modified or removed as part of this lab.

## 13. Conclusion

The lab successfully demonstrated endpoint PowerShell investigation using Windows event logs, Sysmon process creation telemetry, process context, command-line analysis, and controlled script execution.

The most significant finding was recurring SYSTEM-level PowerShell execution launched by WMI Provider Host. This remains an investigation lead requiring further validation, not a confirmed malicious finding.
