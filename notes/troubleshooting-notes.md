# Troubleshooting Notes – PowerShell Threat Investigation

## 1. PowerShell Core Event Channel Not Found

### Issue

The following query returned an error:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = "PowerShellCore/Operational"
    StartTime = $StartTime
}
```

Error:

```text
Get-WinEvent: The parameter is incorrect.
```

### Investigation

The available PowerShell event channels were enumerated:

```powershell
Get-WinEvent -ListLog *PowerShell* |
    Select-Object LogName, IsEnabled, RecordCount
```

The output showed:

```text
Microsoft-Windows-PowerShell/Operational
```

but did not show:

```text
PowerShellCore/Operational
```

The channel was also checked with:

```powershell
wevtutil.exe gl "PowerShellCore/Operational"
```

Result:

```text
The specified channel could not be found.
```

### Resolution

The channel was treated as unavailable. A conditional check was used before attempting collection.

```powershell
$CoreLog = Get-WinEvent -ListLog "PowerShellCore/Operational" -ErrorAction SilentlyContinue

if ($null -ne $CoreLog -and $CoreLog.IsEnabled) {
    $PowerShellCoreEvents = Get-WinEvent -FilterHashtable @{
        LogName   = $CoreLog.LogName
        StartTime = $StartTime
    } -ErrorAction SilentlyContinue
}
else {
    Write-Host "PowerShell Core Operational channel is unavailable or disabled."
}
```

### Lesson

Do not assume that an event channel exists simply because a particular PowerShell version is installed. Enumerate available channels before collecting events.

## 2. Empty Controlled Script Telemetry Exports

### Issue

The following files were generated but contained zero bytes:

```text
powershell-script-events.csv
sysmon-script-process-events.csv
```

### Investigation

The controlled script was executed successfully, and its output file contained the expected endpoint information.

The script hash was also recorded.

### Assessment

The output artifact confirmed successful script execution. However, the selected telemetry queries did not produce matching records in their exports.

Possible factors include event availability, event timing, channel configuration, query matching, or collection scope. The available evidence does not establish which factor caused the empty exports.

### Lesson

An empty event export does not prove that an action did not occur. Validate execution using independent evidence and document telemetry limitations.

## 3. Missing PowerShell Logging Policy Registry Keys

### Issue

The following registry paths were not found:

```text
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription
```

### Assessment

The inspected policy registry keys were absent.

This does not independently prove that no PowerShell logging was occurring. Other logging sources and configurations may still provide telemetry.

### Lesson

Record the actual configuration evidence. Do not infer that every PowerShell logging capability is disabled solely because these policy keys are absent.

## 4. Repeated PowerShell Process Creation Records

### Observation

Sysmon Event ID 1 showed repeated PowerShell 5.1 process creation records.

The process command line referenced:

```text
C:\WMIPermanentEventLab\Payload\wmi-payload.ps1
```

The parent process was:

```text
C:\Windows\System32\wbem\WmiPrvSE.exe
```

The process ran under:

```text
NT AUTHORITY\SYSTEM
```

### Assessment

The repeated execution pattern and WMI parent process warranted further investigation.

However, the process records alone did not establish the script's purpose or whether the activity was malicious.

### Lesson

Investigate the complete execution chain, including the parent process, command line, script contents, execution frequency, and WMI configuration.

## 5. Event Record Counts and Collection Windows

### Observation

The Windows PowerShell Operational channel returned 149 records, while Sysmon returned 107 PowerShell-related process creation records.

The Sysmon collection output covered 07:40:54 to 07:55:56, while the overall investigation continued until 08:09:19.

### Lesson

Do not treat all exported event data as if it covers the complete investigation window. Record the actual time range represented by each data source.

## 6. Evidence Integrity

### Observation

SHA256 hashes were generated for collected files.

Empty CSV exports produced the standard SHA256 hash of an empty file:

```text
E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855
```

### Lesson

An empty file can still be included in an evidence inventory and integrity manifest. Its hash confirms the contents of the file at the time of hashing, not the reason it was empty.

## 7. Command History Handling

### Observation

The exported PowerShell command history was approximately 700 KB and included commands from previous labs.

### Lesson

Command history can contain sensitive paths, usernames, operational details, and other information. Review and sanitise it before sharing or publishing it.

## 8. General Investigation Lessons

- Enumerate event channels before querying them.
- Use conditional collection when a channel may not exist.
- Preserve errors and collection limitations.
- Do not interpret empty exports as proof of no activity.
- Correlate process creation events with parent processes and command lines.
- Treat execution-policy bypass as an investigation indicator, not proof of malicious intent.
- Preserve original evidence and calculate hashes.
- Separate confirmed observations from assumptions and hypotheses.
- Avoid modifying suspicious scripts or persistence mechanisms before evidence collection.
