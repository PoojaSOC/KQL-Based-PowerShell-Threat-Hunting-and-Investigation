# KQL-Based PowerShell Threat Hunting and Investigation

## Project Overview

This project demonstrates a practical threat hunting investigation using Microsoft Defender XDR Advanced Hunting and Kusto Query Language (KQL) to identify and investigate potentially suspicious PowerShell activity.

The investigation focuses on analysing process execution events, examining parent-child process relationships, correlating process activity with network connections, and validating findings through a controlled live endpoint spot check.

The project follows a SOC investigation workflow, moving from initial activity discovery to evidence correlation, investigation findings and detection validation.

## Project Objectives

- Establish a baseline of PowerShell execution activity.
- Identify potentially suspicious PowerShell process execution patterns.
- Examine process relationships and parent process information.
- Correlate endpoint process events with network connection activity.
- Investigate unmatched and incomplete telemetry.
- Perform a controlled live PowerShell activity validation.
- Document investigation findings and supporting evidence.

## Investigation Environment

| Component | Technology |
|---|---|
| Endpoint Security Platform | Microsoft Defender XDR |
| Investigation Interface | Advanced Hunting |
| Query Language | Kusto Query Language (KQL) |
| Endpoint Operating System | Windows 11 |
| Activity Under Investigation | PowerShell |
| Investigation Method | Threat Hunting and Event Correlation |

## Investigation Scope

The investigation covered the following areas:

### 1. PowerShell Activity Baseline

Reviewed PowerShell process execution records to understand observed activity and identify processes requiring further investigation.

### 2. Process Execution Context

Examined process execution details, including parent processes, user accounts and available command-line information.

### 3. Process and Network Correlation

Correlated endpoint process activity with network connection telemetry to investigate associated network behaviour.

### 4. Unmatched Event Investigation

Reviewed unmatched process and network observations, considering telemetry limitations, process identifiers and event correlation reliability.

### 5. Live Endpoint Validation

Performed a controlled PowerShell execution spot check on the designated Windows 11 endpoint to validate live telemetry collection.

## Investigation Findings

The investigation identified several observations requiring further analysis:

- A reused process identifier (PID) was observed, demonstrating the importance of considering process creation times when correlating events.
- Multiple network connections required investigation and contextual analysis.
- Unmatched process and network events highlighted the limitations of relying on individual telemetry records.
- An Excel-parented PowerShell process associated with Maya Perera was identified as the strongest investigation lead.
- Command-line information was unavailable for this observation, limiting the ability to establish the exact PowerShell activity.
- Network observations included both successful and failed connection activity.

**Investigation conclusion:** The observations identified investigation leads and potentially unusual activity patterns. However, the available evidence does not establish that malicious activity occurred. Further investigation would be required before classifying the activity as malicious.

## Tools and Techniques

- Microsoft Defender XDR Advanced Hunting
- Kusto Query Language (KQL)
- Device process event analysis
- Process parent-child relationship analysis
- Network connection correlation
- Process identifier and timestamp correlation
- Endpoint telemetry validation


## Skills Demonstrated

- Threat hunting and investigation
- KQL query development
- PowerShell activity analysis
- Endpoint process investigation
- Parent-child process analysis
- Network event correlation
- Security telemetry interpretation
- Evidence validation and documentation
- SOC investigation reporting

## Evidence and Documentation

Screenshots and supporting investigation evidence are maintained in the `Screenshots-Sanitized` directory.

Detailed KQL queries, validation records and investigation findings are maintained in their respective repository folders.

All evidence should be sanitised before publication.

## Final Outcome

This project demonstrates practical experience using Microsoft Defender XDR and KQL to investigate PowerShell execution activity, correlate endpoint and network telemetry, assess investigation leads and validate endpoint security monitoring.

It reflects a structured SOC threat hunting approach, with emphasis on evidence-based analysis, investigation accuracy and documenting findings without making unsupported security conclusions.
