# Investigation Timeline – PowerShell Threat Investigation

**Host:** DESKTOP-9MMM37V  
**Date:** 22 December 2026  
**Workspace:** `C:\EPP-EDR-Labs\Step03-Lab03`

## Timeline

| Time | Activity | Observation |
|---|---|---|
| 07:40:32 | Baseline collection | Host, user, PowerShell version, and collection time recorded. |
| 07:40:40 | Security service review | Sysmon64, WazuhSvc, and WinDefend reported Running. |
| 07:40:49 | Investigation start | Start time recorded. |
| 07:41 onwards | Logging assessment | Windows PowerShell Operational channel found enabled. |
| 07:42 onwards | Policy inspection | Script Block Logging, Module Logging, and Transcription policy keys not found. |
| 07:43 onwards | Process enumeration | Active PowerShell 7 process PID 5488 identified. |
| 07:40:49–07:53:41 | Windows PowerShell event collection | 149 Event ID 40961 records collected. |
| 07:40:54–07:55:56 | Sysmon process collection | 107 PowerShell-related process creation records collected. |
| During collection | WMI-related activity identified | 106 recurring PowerShell 5.1 executions launched by WmiPrvSE.exe under SYSTEM. |
| 07:54:32 | Event channel verification | `wevtutil.exe` executed to check PowerShell Core channel availability. |
| 07:54 onwards | PowerShell Core troubleshooting | Channel confirmed unavailable. |
| 08:03:29 | Command history export | PowerShell command history collected. |
| 08:04:20 | Controlled script creation | `lab03-test.ps1` created. |
| 08:04:42 | Script hashing | SHA256 hash recorded. |
| 08:05:43 | Controlled script output | Expected endpoint information present in output file. |
| 08:06:06 | Controlled script execution time recorded | Execution timestamp documented. |
| 08:07:11 | Controlled telemetry exports | PowerShell and Sysmon matching export files remained empty. |
| 08:09:19 | Investigation end | End time recorded. |

## Key Timeline Finding

The recurring PowerShell 5.1 executions were observed at approximately five-second intervals between 07:40:54 and 07:55:56.

The processes were launched by:

```text
C:\Windows\System32\wbem\WmiPrvSE.exe
```

They used the following command line:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"
```

The processes ran as `NT AUTHORITY\SYSTEM`.

This activity is the primary lead for follow-up investigation. Its legitimacy and purpose were not established.

## Investigation Duration

```text
Start:    22 December 2026 07:40:49
End:      22 December 2026 08:09:19
Duration: 28 minutes, 29.816 seconds
```

## Timeline Limitations

- The Sysmon process export covered a shorter period than the overall investigation.
- The PowerShell Core Operational channel was unavailable.
- The controlled script's matching telemetry exports were empty.
- The timeline records observed collection and execution activity; it does not establish the origin or purpose of the recurring WMI-triggered executions.
