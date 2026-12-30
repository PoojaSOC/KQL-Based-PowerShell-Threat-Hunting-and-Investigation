# Process and Network Correlation

## Purpose

This investigation checks whether network activity can be associated with the correct PowerShell process instance.

The purpose is not simply to find network connections that occurred around the same time as PowerShell activity. Correlation must use reliable process identity and device context so that one process does not incorrectly inherit another process's network activity.

## Investigation Scope

| **Item** | **Value** |
|---|---|
| Case reference | FR-HUNT-05 |
| Investigation window | 23 October 2026, 03:00–03:45 UTC |
| Process data source | `DeviceProcessEvents` |
| Network data source | `DeviceNetworkEvents` |
| Process executables | `powershell.exe`, `pwsh.exe` |
| Primary correlation fields | `DeviceId`, `ProcessUniqueId`, `InitiatingProcessUniqueId` |

Both event streams are restricted to the same investigation window. The start time is inclusive and the end time is exclusive.

## Correlation Method

The query uses two identity fields together with device context:

- `DeviceId` identifies the device on which the activity occurred.
- `ProcessUniqueId` identifies the process instance in the process event.
- `InitiatingProcessUniqueId` identifies the initiating process instance in the network event.

The process-side `ProcessUniqueId` is compared with the network-side `InitiatingProcessUniqueId` on the same device.

A process ID (`ProcessId`) is included in the output for investigation and readability, but it is not used by itself as the correlation key. A PID can be reused by another process instance, and the same PID can occur on different devices.

## Join Behaviour

The investigation uses two complementary joins.

### Process-to-Network Left Outer Join

A left outer join keeps every selected PowerShell process in the results.

- If a process has matching network events, those events appear alongside the process.
- If a process has multiple matching network events, each connection remains a separate result row.
- If a process has no matching network event, it remains visible and is labelled `ProcessWithoutNetwork`.

This avoids losing process records simply because no matching network event was found.

### Network-to-Process Left Anti Join

A left anti join identifies PowerShell-related network events that have no matching process record in the selected process set.

These records are labelled `NetworkWithoutProcess`.

They are kept separate from processes without network activity because the two situations represent different evidence gaps.

## Correlation Evidence

**Process and network correlation results**

![Process and network correlation results](../Screenshots-Sanitized/05-process-network-correlation-results.png)

**Unmatched network event results**

![Unmatched network event results](../Screenshots-Sanitized/06-unmatched-network-event-results.png)

**Network connection outcome validation**

![Network connection outcome validation](../Screenshots-Sanitized/09-network-connection-outcome-validation.png)

**PID reuse validation**

![PID reuse validation](../Screenshots-Sanitized/15-pid-reuse-validation.png)

**Process and network correlation validation**

![Process and network correlation validation](../Screenshots-Sanitized/16-process-network-correlation-validation.png)

## Key Observations from the Supplied Synthetic Evidence

### Maya Perera — Excel-Parented PowerShell

The process record at 03:03 UTC on `FR-WIN11-02` identifies Maya Perera's PowerShell process with `excel.exe` as its parent.

The supplied network evidence contains two observations associated with that process instance:

- A successful connection to `unclassified-service.example`.
- A failed connection to `unclassified-backup.example`.

The successful and failed outcomes must remain distinguishable. A failed connection is not proof that the process was harmless, and a successful connection is not proof that the destination was malicious.

The Excel-parented process remains the strongest investigation lead. Its command-line information is unavailable in the supplied exercise extract, so the purpose of the PowerShell execution cannot be confirmed from that record alone.

### Reused Process IDs

The supplied records include repeated PIDs, including PID `4210` and PID `5100`.

The records demonstrate why PID alone is not a reliable correlation key. Device context and stable process identity distinguish the separate process instances and prevent unrelated network observations from being attached to the wrong process.

### Process Without a Matching Network Record

The `pwsh.exe` process associated with Dev Patel at 03:14 UTC on `FR-WIN11-03` has no matching network observation in the supplied investigation-window records.

This is recorded as a process without correlated network activity. It does not establish that the process was suspicious.

### Network Event Without a Matching Process Record

The supplied network evidence includes a PowerShell-related connection at 03:41 UTC on `FR-WIN11-03`, associated with PID `8020` and process identity `c-8020-missing`.

There is no corresponding process record in the supplied process extract. This is recorded separately as a network event without a matching process record.

## Stable Identity and Fallback Handling

When `ProcessUniqueId` and `InitiatingProcessUniqueId` are populated, the query uses them together with `DeviceId`.

If stable process identity is missing in live telemetry, the event should not automatically be correlated using PID alone.

A PID, device and time comparison may help an analyst investigate a possible relationship, but it is weaker evidence and must be clearly labelled as an unconfirmed association.

If the available fields cannot establish a reliable relationship, the event should remain uncorrelated.

## Evidence Source and Limitations

The detailed findings above are from the supplied synthetic exercise records. They are not live endpoint findings.

The query is written for the live Microsoft Defender Advanced Hunting tables. The exercise's supplied inline inputs use simplified, compatible field names. When analysing those inputs in a KQL-capable workspace, the input expressions must be mapped to the fields used by the query.

Other limitations include:

- A network event does not reveal the full purpose of a process.
- A successful connection does not establish that a destination is trusted.
- A failed connection does not establish that an activity was benign.
- Missing process records may reflect incomplete input coverage rather than an actual absence of process execution.
- Time-window restrictions can exclude related events outside the selected period.

## Outcome

The correlation approach preserves one-to-many network observations, identifies processes without matching network activity, and separately identifies network events without matching process records.

Using device context and stable process identity reduces the risk of incorrect associations caused by reused PIDs. The findings support further investigation of the Excel-parented PowerShell process, but do not establish malicious activity.
