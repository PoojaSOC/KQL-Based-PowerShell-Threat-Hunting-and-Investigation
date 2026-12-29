# PowerShell Process Context Investigation

## Purpose

This investigation examines the execution context of PowerShell processes recorded in Microsoft Defender XDR.

The objective is to understand how PowerShell was launched, which user account was associated with the activity, and whether the parent process or other execution details require further investigation.

## Data Source

`DeviceProcessEvents`

## Investigation Focus

The investigation examines the following process attributes:

| Attribute | Investigation purpose |
|---|---|
| DeviceName | Identifies the endpoint where execution occurred. |
| AccountName | Identifies the associated user account. |
| FileName | Identifies the executed process. |
| ProcessId | Identifies the process instance. |
| InitiatingProcessFileName | Identifies the parent process. |
| InitiatingProcessCommandLine | Provides information about the parent process execution. |
| ProcessCommandLine | Provides the PowerShell execution command, when available. |
| Timestamp | Establishes when the process event was recorded. |

## Investigation Workflow

The following workflow represents the process context investigation.

```mermaid
flowchart TD
    A["Process Execution Event"] --> B["Identify PowerShell Process"]
    B --> C["Examine Parent Process"]
    C --> D["Review Associated User Account"]
    D --> E["Check Process ID and Timestamp"]
    E --> F["Review Command-Line Information"]
    F --> G{"Does the Activity Require Further Investigation?"}
    G -->|Yes| H["Record Investigation Lead"]
    G -->|No| I["Document Observed Activity"]
    H --> J["Correlate Supporting Evidence"]
    I --> K["Record Findings"]
    J --> K
```

## Investigation Observations

The process context investigation identified an Excel-parented PowerShell process associated with the user account Maya Perera.

This observation was selected as the strongest investigation lead because PowerShell was launched in the context of an Excel parent process.

However, command-line information was unavailable, limiting visibility into the exact activity performed by PowerShell.

The observation was therefore treated as an investigation lead rather than confirmation of malicious execution.

## Investigation Considerations

- Parent process relationships provide useful execution context.
- Process identifiers must be considered alongside device information and timestamps.
- Process IDs can be reused, so PID alone is not sufficient to establish event relationships.
- Missing command-line information limits investigation visibility.
- Parent-child relationships should be assessed alongside other available endpoint and network evidence.

## Investigation Outcome

The investigation established additional context around observed PowerShell execution activity and identified an Excel-parented PowerShell process requiring further examination.

The findings contributed to the subsequent process and network correlation investigation.
