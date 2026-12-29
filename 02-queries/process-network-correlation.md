# PowerShell Process and Network Correlation

## Purpose

This investigation examines the relationship between PowerShell process execution events and network connection activity recorded in Microsoft Defender XDR.

The objective is to determine whether network activity can be associated with investigated endpoint processes and identify observations requiring further investigation.

## Data Sources

| Data table | Purpose |
|---|---|
| `DeviceProcessEvents` | Provides endpoint process execution information. |
| `DeviceNetworkEvents` | Provides network connection activity associated with endpoint processes. |

## Correlation Approach

Process and network events were examined using available endpoint identifiers, process identifiers and event timestamps.

The investigation considered:

- Device name and process identifier.
- Process execution timestamps.
- Initiating process information.
- Remote IP addresses and ports.
- Network connection status.
- Matched and unmatched telemetry records.

## Investigation Workflow

```mermaid
flowchart TD
    A["PowerShell Process Events"] --> B["Identify Device and Process ID"]
    B --> C["Retrieve Network Connection Events"]
    C --> D["Compare Device Information"]
    D --> E["Correlate Process Identifiers"]
    E --> F["Review Event Timestamps"]
    F --> G["Examine Remote IP and Port"]
    G --> H["Review Connection Status"]
    H --> I["Document Correlation Results"]
    I --> J["Assess Investigation Findings"]
```

## Investigation Observations

The process and network correlation investigation identified the following observations:

### 1. Multiple Network Connections

Multiple network connection events were observed during the investigation. These required examination in the context of the associated endpoint process activity.

### 2. Successful and Failed Network Observations

Both successful and failed network connection observations were identified.

Connection status provided additional context for understanding the recorded network activity but did not independently establish malicious behaviour.

### 3. Process Identifier Reuse

A reused process identifier (PID) was observed during the investigation.

This highlighted the importance of considering device identity and event timestamps when correlating process and network telemetry. A PID alone cannot reliably establish that two events belong to the same process instance.

### 4. Unmatched Events

Some process and network observations could not be directly correlated.

These unmatched records required separate consideration because incomplete telemetry and correlation limitations can affect investigation results.

## Correlation Considerations

Reliable process and network correlation requires more than matching process identifiers.

The investigation considered:

- Whether events originated from the same endpoint.
- Whether process identifiers referred to the same process instance.
- Whether timestamps were consistent with the observed activity.
- Whether sufficient process information was available.
- Whether network observations could be reliably attributed to the investigated process.

## Investigation Outcome

The investigation provided additional visibility into network activity associated with endpoint process execution.

It also demonstrated the importance of validating process identifiers, reviewing timestamps and investigating unmatched telemetry before drawing conclusions.

The observed network activity was treated as supporting investigation evidence rather than standalone confirmation of malicious activity.

Detailed investigation conclusions are documented in the main threat hunting report.
