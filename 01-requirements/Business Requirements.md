# Business Requirements – KQL-Based PowerShell Threat Hunting and Investigation

## 1. Purpose

This document defines the business requirements for a PowerShell threat hunting investigation at FinRetail Global.

The purpose is to establish how the Security Operations Centre (SOC) should identify, assess and investigate potentially unusual PowerShell activity across Windows endpoints.

The investigation uses endpoint security telemetry to distinguish expected administrative activity from observations that may require further security investigation.

## 2. Business Scenario

FinRetail Global relies on Windows endpoints to support its finance and business operations.

PowerShell is used for legitimate system administration, automation and scheduled maintenance activities. However, the same technology can also be misused to execute suspicious commands, launch additional processes or communicate with external destinations.

A finance employee reported that a terminal window opened while a spreadsheet was in use. This raised a concern about whether the activity was expected or potentially suspicious.

The SOC also needed to consider that approved inventory and help-desk scripts execute PowerShell on pilot devices.

The business therefore required a repeatable investigation approach that could examine the available evidence without automatically treating every PowerShell execution as malicious.

## 3. Business Problem

Without sufficient visibility into PowerShell execution and its surrounding activity, the SOC may have difficulty determining:

- Which user account and endpoint were associated with a process.
- Whether the process was launched by an expected parent process.
- Whether the available command-line information supports a routine or unusual explanation.
- Whether network activity can be associated with the correct process instance.
- Whether missing or incomplete telemetry prevents a reliable conclusion.

Relying on process names or process identifiers alone may result in incorrect associations and misleading investigation conclusions.

## 4. Business Objectives

The investigation was designed to support the following business objectives:

1. Improve visibility into PowerShell execution across the investigated endpoints.
2. Establish a baseline against which activity in the investigation window can be assessed.
3. Identify process execution patterns that differ from expected administrative activity.
4. Provide context about the user, device and parent process associated with PowerShell execution.
5. Examine related network activity where reliable correlation is possible.
6. Identify evidence gaps and telemetry limitations.
7. Support consistent, evidence-based SOC investigation decisions.
8. Confirm that the designated lab endpoint produces observable PowerShell process telemetry.

## 5. Investigation Scope

### In Scope

- PowerShell execution on the supplied Windows endpoint dataset.
- Comparison of baseline and investigation activity.
- User and device context.
- Parent-process relationships.
- Available process command-line information.
- Related network observations.
- Process identity and PID reuse considerations.
- Unmatched process and network records.
- Controlled, benign live endpoint telemetry validation.
- Documentation of investigation evidence and conclusions.

### Out of Scope

- Executing malicious payloads or conducting destructive testing.
- Unauthorised access to systems or external destinations.
- Unauthorised penetration testing.
- Changes to production endpoint configurations.
- Treating an unusual observation as a confirmed security incident without sufficient evidence.
- Attributing activity to a person solely from an account name in a telemetry record.

# PowerShell Threat Hunting Investigation Workflow

## Overview

This diagram illustrates the investigation workflow followed during Project FR-HUNT-05.

The process begins with defining the investigation scope and time windows, followed by PowerShell baseline analysis, process investigation, network correlation, evidence validation and the final assessment.

## Investigation Workflow

```mermaid
flowchart TD
    A["Define Investigation Scope and Time Windows"]
    B["Establish PowerShell Baseline"]
    C["Investigate PowerShell Process Context"]
    D["Correlate Process and Network Events"]
    E["Validate PID Reuse and Unmatched Events"]
    F["Compare Activity with Approved Records"]
    G["Review and Validate Evidence"]
    H["Assess Findings and Evidence Limitations"]
    I["Document Conclusion and Recommended Follow-up"]

    A --> B
    B --> C
    C --> D
    D --> E
    E --> F
    F --> G
    G --> H
    H --> I
```

## Investigation Outcome

The workflow supported the identification of the Excel-parented PowerShell process associated with Maya Perera as the strongest investigation lead.

The available evidence did not confirm malicious activity. Further investigation was recommended because the process command-line information was unavailable and additional context was required.

## 6. Business and Operational Requirements

| ID | Requirement | Expected business value |
|---|---|---|
| BR-01 | Establish a defined PowerShell activity baseline. | Provides a reference for assessing observed activity. |
| BR-02 | Retain device and account context for investigated processes. | Helps the SOC understand where and under which account activity occurred. |
| BR-03 | Examine parent-process and command-line information where available. | Provides additional context for assessing process execution. |
| BR-04 | Correlate process and network observations using reliable process identity. | Reduces incorrect associations between unrelated events. |
| BR-05 | Identify unmatched and incomplete telemetry. | Makes investigation limitations visible. |
| BR-06 | Consider approved administrative activity when assessing observations. | Helps distinguish plausible routine activity from investigation leads. |
| BR-07 | Validate live endpoint telemetry using benign activity. | Provides confidence that expected process telemetry is observable. |
| BR-08 | Record findings and conclusions using supporting evidence. | Supports repeatable investigation and clear SOC handover. |

## 7. Security and Evidence Handling Requirements

The investigation must follow these principles:

- Use the supplied synthetic exercise records for the scenario-based investigation.
- Keep synthetic investigation findings separate from observations collected during the live lab endpoint validation.
- Preserve relevant evidence, including records with missing command-line information or unmatched correlation.
- Use process identity and device context rather than relying on PID alone.
- Treat an apparent match with approved activity as supporting context, not independent proof of authorisation.
- Avoid declaring activity malicious unless the evidence supports that conclusion.
- Sanitise screenshots and other evidence before publishing them to the public GitHub repository.

## 8. Completion Criteria

The practical investigation is considered complete when:

- The PowerShell baseline has been examined.
- Process execution context has been investigated.
- Process and network observations have been correlated where possible.
- PID reuse and unmatched events have been considered.
- The supplied approved activity context has been assessed.
- Live PowerShell telemetry has been checked on the designated lab endpoint.
- Findings, limitations and the final assessment have been documented.
- Supporting evidence has been organised for review.

## 9. Project Reference

| Field | Details |
|---|---|
| Case reference | FR-HUNT-05 |
| Organisation | FinRetail Global |
| Project | KQL-Based PowerShell Threat Hunting and Investigation |
| Investigation type | Endpoint threat hunting |
| Primary activity | PowerShell execution |
| Security platform | Microsoft Defender XDR |
| Validation endpoint | WIN11-SOC-02 |
| Project status | Practical investigation completed |
