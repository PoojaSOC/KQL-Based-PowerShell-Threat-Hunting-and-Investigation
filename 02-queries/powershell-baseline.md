# PowerShell Activity Baseline – KQL Investigation

## Purpose

This query establishes a baseline of PowerShell execution activity recorded by Microsoft Defender XDR.

The baseline covers the assigned one-hour period on 23 October 2026. It provides visibility into PowerShell activity across monitored devices, user accounts, executable types and parent processes.

The baseline helps the SOC distinguish activity that appears consistent with routine administration from activity that may require further investigation.

## Data Source

`DeviceProcessEvents`

This Microsoft Defender XDR table records process execution activity observed on monitored endpoints.

## Baseline Time Window

| **Setting** | **Value** |
|---|---|
| Start time | 23 October 2026, 02:00 UTC |
| End time | 23 October 2026, 03:00 UTC |
| Start boundary | Inclusive |
| End boundary | Exclusive |
| PowerShell engines | `powershell.exe` and `pwsh.exe` |

## KQL Query

```kusto
DeviceProcessEvents
| where Timestamp >= datetime(2026-10-23T02:00:00Z)
    and Timestamp < datetime(2026-10-23T03:00:00Z)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| summarize
    TotalExecutions = count(),
    UniqueCommands = dcount(ProcessCommandLine),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by DeviceName,
       AccountName,
       FileName,
       InitiatingProcessFileName
| order by TotalExecutions desc
```

## Query Logic

| **KQL operation** | **Description** |
|---|---|
| `DeviceProcessEvents` | Retrieves endpoint process execution events. |
| `Timestamp >= datetime(...)` | Includes events from the start of the baseline window. |
| `Timestamp < datetime(...)` | Excludes events at or after the end of the baseline window. |
| `FileName in~` | Filters for both PowerShell executable names without case sensitivity. |
| `count()` | Counts recorded PowerShell executions in each group. |
| `dcount(ProcessCommandLine)` | Estimates the number of distinct command-line values in each group. |
| `min(Timestamp)` | Identifies the earliest observed execution in each group. |
| `max(Timestamp)` | Identifies the latest observed execution in each group. |
| `by` | Groups results by device, account, PowerShell engine and parent process. |
| `order by` | Sorts groups by execution volume, highest first. |

## Investigation Value

The baseline provides visibility into:

- PowerShell execution volume across monitored devices.
- User accounts associated with PowerShell activity.
- Use of Windows PowerShell (`powershell.exe`) and PowerShell 7 (`pwsh.exe`).
- Parent processes that started PowerShell.
- The first and last observed execution times for each group.
- The estimated number of distinct command-line values.

The parent process and account information help establish context for later investigation.

## Baseline Validation Evidence

**Baseline time-window boundary validation**

![Baseline time-window boundary validation](../Screenshots-Sanitized/12-baseline-time-window-boundary-validation.png)

**PowerShell engine coverage validation**

![PowerShell engine coverage validation](../Screenshots-Sanitized/14-powershell-engine-coverage-validation.png)

## Interpretation

A high volume of PowerShell executions does not automatically indicate malicious activity. PowerShell is commonly used for legitimate administration, scheduled tasks and automation.

For example, activity associated with an approved inventory or help-desk script may be consistent with expected operational work.

Baseline results should be compared with the approved activity register and assessed alongside process context, parent-child relationships, command-line evidence and related network activity.

## Limitations

- The baseline covers only the assigned one-hour period. It may not represent normal activity over longer periods.
- Results depend on the endpoint telemetry available in Microsoft Defender XDR.
- `dcount()` provides an estimated distinct count rather than an exact count.
- Missing command-line values can affect the distinct command count.
- A baseline identifies observed activity patterns but cannot independently establish whether an execution is malicious.
- An unfamiliar parent process or account requires further investigation and should not automatically be treated as malicious.

## Outcome

The baseline provides a reference point for the investigation window. It supports comparison of PowerShell engines, devices, accounts and parent processes before examining individual process activity in greater detail.
