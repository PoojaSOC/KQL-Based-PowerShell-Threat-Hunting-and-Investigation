# PowerShell Threat Hunting Investigation Report

## 1. Case Information

| Item | Details |
|---|---|
| Case Reference | FR-HUNT-05 |
| Investigation Type | PowerShell Threat Hunting |
| Investigation Platform | Microsoft Defender XDR Advanced Hunting |
| Query Language | Kusto Query Language (KQL) |
| Data Sources | DeviceProcessEvents, DeviceNetworkEvents |
| Baseline Window | 23 October 2026, 02:00–03:00 UTC |
| Investigation Window | 23 October 2026, 03:00–03:45 UTC |
| Live Validation Endpoint | WIN11-SOC-02 |

## 2. Investigation Objective

The investigation examined PowerShell-related process activity and associated network connections to identify unusual behaviour and potential security risks.

The objective was to understand the relationship between process execution and network activity, identify investigation leads, compare observations with approved activity, and assess whether the available evidence indicated suspicious or malicious behaviour.

## 3. Investigation Scope and Evidence Sources

The investigation used two types of evidence.

### 3.1 Synthetic Investigation Evidence

The main investigation used the supplied fictional FinRetail records:

- `device_process_events.csv`
- `device_network_events.csv`
- `approved_activity.csv`
- `hunt_intake.txt`

These records represented process execution, network activity and approved operational activity across the synthetic FinRetail devices.

### 3.2 Live Endpoint Validation

A separate live telemetry spot check was performed using Microsoft Defender XDR Advanced Hunting on the authorised lab endpoint `WIN11-SOC-02`.

The live check returned PowerShell process telemetry, including a command line containing `Get-Date`. This provided a benign example of PowerShell activity in the live lab environment.

The live endpoint observation was used to validate telemetry availability and demonstrate a benign PowerShell process. It was not treated as part of the synthetic FinRetail investigation evidence.

## 4. Investigation Approach

The investigation used Microsoft Defender XDR Advanced Hunting to examine endpoint process and network telemetry.

The work was divided into three main stages:

**PowerShell baseline:** Reviewed PowerShell and PowerShell 7 execution patterns during the baseline window, including executable names, accounts, devices and parent processes.

**Process context:** Examined PowerShell process starts during the investigation window, including timestamps, user accounts, parent processes, process identity and command-line evidence.

**Process and network correlation:** Compared PowerShell process records with related network events to identify successful connections, failed connections, processes without network observations and network records without a matching process record.

The correlation approach used device identity and stable process-instance identifiers where available. PID alone was not treated as sufficient to identify a process instance.

The detailed query logic is documented separately in the `02-queries/` directory.

## 5. Key Investigation Observations

### 5.1 PowerShell Process Baseline

PowerShell process activity was reviewed during the baseline window to understand execution patterns and establish a comparison point for the investigation.

The baseline query examined both `powershell.exe` and `pwsh.exe`, including their parent processes and associated accounts.

**PowerShell baseline query results**

![PowerShell baseline query results](../Screenshots-Sanitized/01-baseline-query-results.png)

**Baseline PowerShell process results**

![Baseline PowerShell process results](../Screenshots-Sanitized/05-baseline-powershell-process-results.png)

**Baseline time-window boundary validation**

![Baseline time-window boundary validation](../Screenshots-Sanitized/12-baseline-time-window-boundary-validation.png)

**PowerShell engine coverage validation**

![PowerShell engine coverage validation](../Screenshots-Sanitized/14-powershell-engine-coverage-validation.png)

### 5.2 PowerShell Process Context

An Excel-parented PowerShell process associated with Maya Perera on `FR-WIN11-02` was identified at 03:03 UTC.

This process was selected as the strongest investigation lead because PowerShell was started by Excel, which warranted further examination in the context of the reported terminal activity.

The command-line information for this process was unavailable. Therefore, the exact command or script executed could not be established from the supplied process record.

**PowerShell process context query results**

![PowerShell process context query results](../Screenshots-Sanitized/03-process-context-query-results.png)

**PowerShell investigation results**

![PowerShell investigation results](../Screenshots-Sanitized/05-powershell-investigation-results.png)

### 5.3 Network Activity and Process Correlation

Network events associated with PowerShell processes were examined to understand the connection activity.

The Maya Perera PowerShell process at 03:03 UTC had two associated network observations:

- One successful connection observation.
- One failed connection observation.

Both observations were retained as separate records in the correlation results.

A successful connection indicates that the telemetry recorded a successful connection outcome. A failed connection indicates that the connection attempt did not succeed. Neither outcome, by itself, establishes malicious activity.

**PowerShell process and network correlation results**

![PowerShell process and network correlation results](../Screenshots-Sanitized/04-process-network-correlation-results.png)

**Process and network correlation investigation results**

![Process and network correlation investigation results](../Screenshots-Sanitized/05-process-network-correlation-results.png)

**Network events within the investigation window**

![Network events within the investigation window](../Screenshots-Sanitized/06-network-events-investigation-window.png)

**Network connection outcome validation**

![Network connection outcome validation](../Screenshots-Sanitized/09-network-connection-outcome-validation.png)

**Process and network correlation validation**

![Process and network correlation validation](../Screenshots-Sanitized/16-process-network-correlation-validation.png)

### 5.4 Process Without a Network Match

Dev Patel's `pwsh.exe` process at 03:14 UTC on `FR-WIN11-03` did not have a matching network event in the supplied investigation-window records.

The process was retained in the correlation output even though no associated network observation was identified.

The absence of a matching network record does not prove that the process performed no other activity. It means that no matching event was available in the supplied network evidence for this investigation.

### 5.5 Network Event Without a Matching Process

The investigation identified a network event at 03:41 UTC on `FR-WIN11-03` that did not have a corresponding process record in the supplied process extract.

This was recorded as an evidence coverage gap rather than automatically attributed to another process.

**Unmatched network event results**

![Unmatched network event results](../Screenshots-Sanitized/06-unmatched-network-event-results.png)

**Additional unmatched network event results**

![Additional unmatched network event results](../Screenshots-Sanitized/07-unmatched-network-event-results.png)

### 5.6 Process Identifier Reuse

The investigation identified reused process identifiers, including PID 4210 and PID 5100.

A PID can be assigned to different process instances over time and can also appear on different devices.

For this reason, PID alone is not a reliable correlation key.

The investigation used device identity together with stable process-instance identifiers, comparing `ProcessUniqueId` from process telemetry with `InitiatingProcessUniqueId` from network telemetry where populated.

This reduced the risk of associating a network event with the wrong process instance.

**PID reuse validation results**

![PID reuse validation results](../Screenshots-Sanitized/08-pid-reuse-validation-results.png)

**Additional PID reuse validation**

![Additional PID reuse validation](../Screenshots-Sanitized/15-pid-reuse-validation.png)

## 6. Live Endpoint Validation

A separate live PowerShell telemetry check was completed on `WIN11-SOC-02`.

Advanced Hunting returned live `DeviceProcessEvents` records, including a PowerShell command line containing `Get-Date`.

`Get-Date` is a benign PowerShell command used to retrieve the current date and time. This observation demonstrated that PowerShell process telemetry was available from the authorised lab endpoint.

This live observation was kept separate from the synthetic FinRetail investigation findings.

**Live PowerShell telemetry from WIN11-SOC-02**

![Live PowerShell telemetry from WIN11-SOC-02](../Screenshots-Sanitized/10-live-powershell-telemetry-win11-soc-02.png)

**Benign Get-Date comparison**

![Benign Get-Date comparison](../Screenshots-Sanitized/11-benign-live-get-date-comparison.png)

**Live PowerShell process inspection record**

![Live PowerShell process inspection record](../Screenshots-Sanitized/05-live-powershell-process-inspect-record.png)

**Live PowerShell process telemetry**

![Live PowerShell process telemetry](../Screenshots-Sanitized/05-live-powershell-process-telemetry.png)

## 7. Investigation Assessment

The Excel-parented PowerShell process associated with Maya Perera was assessed as the strongest investigation lead.

The available telemetry establishes that:

- A PowerShell process was recorded on `FR-WIN11-02`.
- The process was associated with Maya Perera.
- Excel was recorded as the parent process.
- The command-line information was unavailable.
- Two network observations were associated with the process: one successful and one failed.

These observations justify further investigation, but they do not establish what command was executed or whether the activity was malicious.

Possible explanations include legitimate spreadsheet-related automation, an approved business process, or an unexpected execution that requires further investigation. The available evidence does not distinguish conclusively between these explanations.

A useful comparison is Alex Tan's `Get-Service` activity, which aligned with approved activity reference OPS-912. This provides an example of how process context and an approved activity record can support a plausible routine explanation.

One important correlation risk is PID reuse. If an analyst matches events using PID alone, a network event from a different process instance could appear to belong to the process under investigation. Device identity and stable process-instance identifiers must therefore be considered.

## 8. Investigation Limitations

The investigation had the following limitations:

- Command-line information was unavailable for the strongest PowerShell investigation lead.
- The supplied evidence did not establish the exact purpose of the Excel-parented PowerShell execution.
- Some network events could not be matched to a process record in the supplied process extract.
- A process without a matching network record could still have performed activity not represented in the available evidence.
- PID reuse introduced a risk of incorrect event correlation if PID alone were used.
- The supplied telemetry did not establish malicious intent or confirm a security incident.

These limitations were considered when interpreting the results. Missing evidence was treated as a limitation rather than as proof of malicious or benign activity.

## 9. Recommended Follow-Up Evidence

Before making a security incident determination, the SOC should request or examine additional evidence relating to the strongest investigation lead.

Recommended follow-up includes:

- Retrieve additional process telemetry or endpoint investigation data that may provide the missing command line.
- Review the Excel process and its surrounding parent-child process activity.
- Check whether an approved spreadsheet, macro, add-in or business workflow could explain the PowerShell execution.
- Review relevant file activity and script execution evidence, where available.
- Examine DNS, proxy, firewall or other network security records to obtain additional context about the observed destinations and connection attempts.
- Confirm whether the activity aligns with the user's expected business activity and any approved change or support records.

These checks would help determine whether the observed execution was expected, unusual or potentially malicious.

## 10. Final Conclusion

The investigation identified PowerShell process and network activity that warranted examination, particularly an Excel-parented PowerShell process associated with Maya Perera on `FR-WIN11-02`.

The process had associated successful and failed network observations, but its command-line information was unavailable. The available evidence therefore did not establish exactly what the process executed or whether the activity was malicious.

The investigation also demonstrated the importance of approved-activity comparisons, retaining processes without network matches, identifying unmatched network records and avoiding PID-only correlation.

**Final assessment:** Suspicious activity was identified for further review, but malicious activity was not confirmed.

## 11. Practical Learning Outcomes

This investigation provided practical experience in:

- Using Microsoft Defender XDR Advanced Hunting.
- Investigating PowerShell process activity with KQL.
- Establishing a baseline for PowerShell execution.
- Reviewing parent-child process relationships.
- Examining endpoint network connection events.
- Correlating process and network telemetry using process-instance identity.
- Recognising PID reuse and unmatched events.
- Comparing observations with an approved activity register.
- Separating suspicious indicators from confirmed malicious activity.
- Documenting investigation findings, confidence and evidence limitations.
