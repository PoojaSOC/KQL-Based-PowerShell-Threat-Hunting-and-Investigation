# Process Context Investigation

## Purpose

This investigation examines PowerShell process starts during the FR-HUNT-05 investigation window.

It provides the context needed to assess which account started PowerShell, which device was involved, which parent process launched it, and what command-line evidence was recorded.

The query includes both `powershell.exe` and `pwsh.exe`. The `in~` operator makes the executable-name comparison case-insensitive.

## Investigation Scope

| **Item** | **Value** |
|---|---|
| Case reference | FR-HUNT-05 |
| Investigation window | 23 October 2026, 03:00–03:45 UTC |
| Data source | `DeviceProcessEvents` |
| Executables | `powershell.exe`, `pwsh.exe` |
| Main investigation focus | Process identity, account, parent process and command-line evidence |

The start time is inclusive and the end time is exclusive. This prevents events outside the assigned investigation window from being included.

## Query Logic

The query returns:

- Timestamp of the process event.
- Device ID and device name.
- Account associated with the process.
- PowerShell executable name.
- Process ID and stable process identity.
- Parent process name.
- Recorded command line.
- Report ID for reference to the original event.

`ProcessUniqueId` is retained because a process ID alone is not sufficient to distinguish separate process instances. The same PID can be reused on one device or appear on different devices.

The query does not filter out empty or unavailable command-line values. Keeping those records visible is important because missing command-line evidence is an investigation limitation, not a reason to discard the process.

## Investigation Evidence

**PowerShell process investigation results**

![PowerShell process investigation results](../Screenshots-Sanitized/05-powershell-investigation-results.png)

## Key Observation

The strongest process-context lead in the supplied synthetic investigation data is the PowerShell process associated with Maya Perera on `FR-WIN11-02`.

The process was recorded at 03:03 UTC, with `excel.exe` as its parent process. The command-line information was unavailable in the supplied exercise extract.

This parent-child relationship warrants further investigation because PowerShell was launched by Excel. However, the available record does not establish that the activity was malicious.

Other process records provide comparison cases, including PowerShell launched by `explorer.exe` and scheduled activity associated with `taskeng.exe` and the `svc-inventory` account.

## Evidence Handling

The process records described above are from the supplied synthetic exercise data. They must not be represented as live endpoint observations.

The live endpoint spot check is documented separately. It used the authorised lab endpoint `WIN11-SOC-02` and a benign PowerShell observation.

## Limitations

- A parent process name provides context but does not prove intent.
- An unavailable command line limits the ability to understand what the process executed.
- A process event alone does not establish whether the process made a network connection.
- Process identity and device context must be retained when correlating process activity with network events.

## Outcome

The process-context query identifies PowerShell activity during the investigation window and preserves the evidence needed for further analysis.

It highlights the Excel-parented PowerShell process as the strongest lead while keeping the assessment evidence-based and avoiding an unsupported conclusion of malicious activity.
