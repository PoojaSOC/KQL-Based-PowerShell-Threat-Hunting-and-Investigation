# Project Requirements – KQL-Based PowerShell Threat Hunting and Investigation

## 1. Project Purpose

The purpose of this project is to investigate PowerShell execution activity using Microsoft Defender XDR Advanced Hunting and Kusto Query Language (KQL).

The investigation aims to identify potentially suspicious process execution patterns, examine process relationships, correlate endpoint and network events, and validate security telemetry through a controlled live endpoint test.

## 2. Business Scenario

FinRetail Global requires improved visibility into PowerShell activity across its Windows endpoints.

PowerShell is a legitimate Windows administration and automation tool. However, it can also be misused to execute suspicious commands, launch other processes and establish network connections.

The SOC team needs to investigate PowerShell activity, identify unusual execution patterns and determine whether available telemetry provides sufficient evidence for further investigation.

## 3. Investigation Objectives

The investigation must:

1. Establish an overview of observed PowerShell execution activity.
2. Identify PowerShell processes and their associated user accounts and devices.
3. Examine parent-child process relationships.
4. Review available process command-line information.
5. Correlate process execution events with network connection events.
6. Investigate unmatched events and potential correlation limitations.
7. Validate live PowerShell telemetry using a controlled endpoint test.
8. Document investigation findings and evidence.

## 4. Investigation Scope

### In Scope

- PowerShell process execution events.
- Windows endpoint telemetry.
- Process names and process identifiers.
- Parent process information.
- User account information.
- Process command-line information where available.
- Network connection events.
- Event timestamps and correlation.
- Controlled live endpoint validation.
- Investigation documentation and evidence.

### Out of Scope

- Executing malicious PowerShell payloads.
- Performing unauthorised penetration testing.
- Modifying production endpoint configurations.
- Attempting unauthorised access to external systems.
- Declaring an incident confirmed without sufficient evidence.

## 5. Technical Requirements

| Requirement | Description |
|---|---|
| Security platform | Microsoft Defender XDR |
| Investigation interface | Advanced Hunting |
| Query language | Kusto Query Language |
| Process telemetry | DeviceProcessEvents |
| Network telemetry | DeviceNetworkEvents |
| Endpoint | Windows 11 |
| Validation approach | Controlled benign PowerShell execution |
| Evidence storage | Sanitised screenshots and investigation records |

## 6. Investigation Requirements

### 6.1 PowerShell Activity Baseline

Review PowerShell execution records to understand observed activity across available endpoints.

### 6.2 Process Context Investigation

Examine process execution details, including:

- Device name.
- Account name.
- Process name.
- Process identifier.
- Parent process.
- Process command line.
- Event timestamp.

### 6.3 Network Correlation

Examine network connection records associated with investigated processes.

Consider process identifiers, device information and timestamps when correlating events.

### 6.4 Unmatched Event Analysis

Investigate events that cannot be directly correlated.

Consider missing telemetry, reused process identifiers, timestamp differences and incomplete process information.

### 6.5 Live Validation

Perform a controlled PowerShell execution on the designated Windows endpoint.

Confirm whether the expected activity is visible in Microsoft Defender XDR Advanced Hunting.

## 7. Evidence Requirements

The project must maintain supporting evidence for the investigation.

| Evidence | Purpose |
|---|---|
| Baseline query results | Demonstrate PowerShell activity discovery |
| Process investigation results | Support process context analysis |
| Network correlation results | Demonstrate process and network investigation |
| Unmatched event results | Support investigation of correlation limitations |
| Live validation results | Demonstrate endpoint telemetry visibility |
| Investigation report | Document findings and conclusions |

All screenshots must be sanitised before being published to GitHub.

## 8. Expected Outcomes

The completed project should demonstrate the ability to:

- Use KQL to investigate PowerShell activity.
- Analyse endpoint process execution telemetry.
- Examine parent-child process relationships.
- Correlate process and network events.
- Recognise limitations in security telemetry.
- Distinguish investigation leads from confirmed malicious activity.
- Validate endpoint monitoring.
- Produce structured SOC investigation documentation.

## 9. Investigation Reference

| Field | Details |
|---|---|
| Case Reference | FR-HUNT-05 |
| Project | KQL-Based PowerShell Threat Hunting and Investigation |
| Platform | Microsoft Defender XDR |
| Investigation Type | Endpoint Threat Hunting |
| Primary Activity | PowerShell Execution |
| Validation Endpoint | WIN11-SOC-02 |
| Status | Practical Investigation Completed |

