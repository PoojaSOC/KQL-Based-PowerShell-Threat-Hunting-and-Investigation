# KQL-Based PowerShell Threat Hunting and Investigation

## Project Overview

This project demonstrates a scenario-based PowerShell threat hunting investigation using Microsoft Defender XDR Advanced Hunting and Kusto Query Language (KQL).

The investigation was based on a FinRetail business scenario in which a finance employee reported that a terminal window opened while a spreadsheet was in use. As scheduled inventory and help-desk scripts also execute PowerShell on pilot devices, the SOC needed to distinguish routine activity from observations requiring further investigation.

The project follows a structured SOC threat hunting workflow: establishing a baseline, examining process execution context, correlating process and network telemetry, validating query behaviour and documenting investigation findings.

**Case Reference:** FR-HUNT-05

## Project Objectives

- Establish a PowerShell execution baseline using `powershell.exe` and `pwsh.exe`.
- Identify PowerShell process activity requiring further investigation.
- Examine process execution context, including parent processes, user accounts and command-line evidence.
- Correlate process events with associated network activity.
- Identify PID reuse and avoid unreliable process-to-network associations.
- Investigate unmatched process and network observations.
- Compare observed activity with the supplied approved activity register.
- Validate live endpoint telemetry through a controlled, benign PowerShell spot check.
- Document findings, evidence gaps and recommended follow-up actions.

## Investigation Environment

| Component | Technology / Scope |
|---|---|
| Endpoint security platform | Microsoft Defender XDR |
| Investigation interface | Advanced Hunting |
| Query language | Kusto Query Language (KQL) |
| Live endpoint operating system | Windows 11 |
| Process activity | Windows PowerShell and PowerShell 7 (`pwsh.exe`) |
| Process telemetry | `DeviceProcessEvents` |
| Network telemetry | `DeviceNetworkEvents` |
| Investigation method | Threat hunting and process-to-network correlation |
| Case reference | FR-HUNT-05 |

## Investigation Scope and Time Windows

The investigation used two fixed UTC time windows:

| Investigation stage | Start time (inclusive) | End time (exclusive) |
|---|---|---|
| PowerShell baseline | 23 October 2026, 02:00 UTC | 23 October 2026, 03:00 UTC |
| Investigation window | 23 October 2026, 03:00 UTC | 23 October 2026, 03:45 UTC |

The synthetic investigation covered three fictional devices:

- `FR-WIN11-01`
- `FR-WIN11-02`
- `FR-WIN11-03`

The live endpoint spot check used the authorised lab endpoint `WIN11-SOC-02`.

## Investigation Methodology

### 1. PowerShell Activity Baseline

Established a baseline of PowerShell execution during the specified baseline window.

The baseline query considers both `powershell.exe` and `pwsh.exe`, examines activity by device and account, and provides process and parent-process context to support comparison with the investigation window.

### 2. Process Execution Context

Examined PowerShell process starts during the investigation window.

The analysis considered:

- Event timestamp and device.
- User account associated with the process.
- PowerShell executable.
- Process identifier and stable process identity where available.
- Parent process.
- Available process command-line information.

Records with missing command-line information were retained so that evidence gaps remained visible.

### 3. Process and Network Correlation

Correlated process execution records with network connection observations.

The correlation considered device identity and stable process identifiers, including `ProcessUniqueId` and `InitiatingProcessUniqueId` where populated.

The investigation also examined:

- Reused process identifiers.
- Multiple network observations associated with one process.
- Successful and failed connection outcomes.
- Processes without matching network observations.
- Network observations without a matching process record.

### 4. Approved Activity Comparison

Compared selected observations with the supplied approved activity register to identify plausible routine explanations.

An apparent match with approved activity was treated as supporting context rather than independent proof of authorisation.

### 5. Live Endpoint Validation

Performed a controlled PowerShell spot check on `WIN11-SOC-02` using benign activity.

The live Advanced Hunting results included PowerShell process telemetry containing `Get-Date`. This demonstrated that the endpoint was producing observable process telemetry.

The live spot check was separate from the fictional FinRetail investigation records and was not used as proof of the synthetic investigation findings.

## Key Investigation Findings

The synthetic investigation identified the following observations:

- An Excel-parented PowerShell process associated with Maya Perera on `FR-WIN11-02` was identified as the strongest lead for further investigation.
- Command-line information was unavailable for this process, preventing confirmation of the exact command or script executed.
- Two network observations were associated with the Maya Perera process instance: one successful connection and one failed connection.
- PID reuse occurred across different process instances and devices. PID alone was therefore insufficient for reliable correlation.
- Dev Patel's PowerShell 7 process on `FR-WIN11-03` had no matching network observation in the supplied investigation-window records.
- A network observation at 03:41 UTC on `FR-WIN11-03` had no corresponding process record in the supplied process extract.
- Other observed PowerShell activity had plausible explanations when compared with the supplied approved activity register.

## Investigation Assessment

The Excel-parented PowerShell process is the strongest investigation lead because its parent process context differs from the expected scheduled inventory activity and its command-line evidence is unavailable.

However, the available telemetry does not establish malicious execution or compromise.

The successful and failed network observations provide additional investigation context, but connection outcomes alone do not establish the purpose or legitimacy of the activity.

Further evidence would be required, including the complete process command line, relevant process-tree activity, user activity context and additional endpoint or network telemetry.

**Final assessment:** Further investigation is warranted. Malicious activity is not confirmed.

## KQL Queries

Three reusable KQL queries were developed for distinct investigation objectives.

| Query file | Purpose |
|---|---|
| `01-powershell-baseline.kql` | Establish the PowerShell execution baseline. |
| `02-process-context.kql` | Examine PowerShell process execution and parent context. |
| `03-process-network.kql` | Correlate process and network observations. |

Explanations, investigation logic and relevant findings are documented separately in the `02-queries/` directory.

## Evidence

The following sanitised screenshots provide supporting evidence for the investigation.

**PowerShell baseline query results**

![PowerShell baseline query results](Screenshots-Sanitized/01-baseline-query-results.png)

**PowerShell process context query results**

![PowerShell process context query results](Screenshots-Sanitized/03-process-context-query-results.png)

**Process-to-network correlation results**

![Process and network correlation results](Screenshots-Sanitized/04-process-network-correlation-results.png)

**PID reuse validation**

![PID reuse validation results](Screenshots-Sanitized/08-pid-reuse-validation-results.png)

**Live PowerShell telemetry from WIN11-SOC-02**

![Live PowerShell telemetry on WIN11-SOC-02](Screenshots-Sanitized/10-live-powershell-telemetry-win11-soc-02.png)

Detailed evidence references and validation outcomes are maintained in the `validation/` directory.

## Skills Demonstrated

- KQL query development and troubleshooting.
- Microsoft Defender XDR Advanced Hunting.
- PowerShell process investigation.
- Process and parent-process analysis.
- Process-to-network event correlation.
- Process identity and PID reuse analysis.
- Security telemetry interpretation.
- Threat hunting and evidence validation.
- SOC investigation reporting.
- Evidence-based security assessment.

## Final Outcome

This project demonstrates a structured approach to investigating potentially unusual PowerShell activity using endpoint process and network telemetry.

It shows how a SOC analyst can establish a baseline, investigate process execution context, correlate network observations, identify evidence gaps and distinguish investigation leads from confirmed malicious activity.

The project also demonstrates the importance of reliable process identity, controlled validation, sanitised evidence and conclusions supported by available telemetry.
