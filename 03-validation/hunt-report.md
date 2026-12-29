# PowerShell Threat Hunting Investigation Report

## 1. Case Information

| Item | Details |
|---|---|
| Case Reference | FR-HUNT-05 |
| Investigation Type | PowerShell Threat Hunting |
| Investigation Platform | Microsoft Defender XDR |
| Query Language | Kusto Query Language (KQL) |
| Data Sources | DeviceProcessEvents, DeviceNetworkEvents |
| Live Validation Endpoint | WIN11-SOC-02 |

## 2. Investigation Objective

The investigation examined PowerShell-related process activity and associated network connections to identify unusual behaviour and potential security risks.

The objective was to understand the relationship between process execution and network activity, identify investigation leads, and assess whether the available evidence indicated suspicious or malicious behaviour.

## 3. Investigation Approach

The investigation used Microsoft Defender XDR Advanced Hunting to examine endpoint telemetry.

The investigation covered:

- PowerShell process execution activity.
- Process context and parent-child relationships.
- Associated network connection events.
- Process and network event correlation.
- Review of unmatched events and potential process identifier reuse.

The detailed query logic is documented separately in the `02-queries/` directory.

## 4. Key Investigation Observations

### 4.1 PowerShell Process Activity

PowerShell process activity was reviewed to understand execution patterns and identify processes requiring further investigation.

An Excel-parented PowerShell process associated with Maya Perera was identified as the strongest investigation lead.

The command-line information was unavailable, limiting the ability to determine exactly what the process was instructed to execute.

### 4.2 Network Activity

Network events associated with the investigation were examined to understand the connection activity.

The investigation identified:

- Multiple network connection events.
- One successful network observation.
- One failed network observation.
- Network events that could not be confidently matched to the expected process context.

These observations required further context before any security conclusion could be made.

### 4.3 Process Identifier Reuse

A reused process identifier (PID) was observed during the investigation.

A PID can be assigned to different processes over time. Therefore, matching events using the PID alone can create incorrect relationships.

Process context and event timestamps must also be considered when correlating process and network activity.

## 5. Investigation Assessment

The Excel-parented PowerShell process was selected as the strongest investigation lead because its parent process and associated user context warranted further review.

However, the available command-line information was insufficient to establish the exact purpose of the execution.

The successful and failed network observations also required additional context. Neither observation alone established malicious activity.

Unmatched events and PID reuse highlighted the importance of careful event correlation before drawing conclusions.

## 6. Investigation Limitations

The investigation had the following limitations:

- Command-line information was unavailable for the strongest PowerShell investigation lead.
- Some network events could not be confidently associated with the expected process.
- PID reuse introduced a risk of incorrect event correlation.
- The available telemetry did not establish malicious intent or confirm a security incident.

These limitations were considered when interpreting the investigation results.

## 7. Final Conclusion

The investigation identified PowerShell process and network activity that warranted examination, particularly an Excel-parented PowerShell process associated with Maya Perera.

However, the available evidence did not establish that the observed activity was malicious.

The investigation therefore concluded that **suspicious activity was identified for review, but malicious activity was not confirmed**.

The findings demonstrate the importance of examining process relationships, network events, timestamps and available command-line information together when investigating PowerShell activity.

## 8. Practical Learning Outcomes

This investigation provided practical experience in:

- Using Microsoft Defender XDR Advanced Hunting.
- Investigating PowerShell process activity with KQL.
- Reviewing parent-child process relationships.
- Examining endpoint network connection events.
- Correlating process and network telemetry.
- Recognising PID reuse and unmatched events.
- Separating suspicious indicators from confirmed malicious activity.
- Documenting investigation findings and evidence limitations.
