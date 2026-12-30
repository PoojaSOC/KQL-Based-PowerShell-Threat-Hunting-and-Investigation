# Live Endpoint Validation

## 1. Purpose

This document records the controlled live endpoint spot check performed to support the PowerShell threat hunting investigation.

The validation provided a practical endpoint check alongside the investigation of PowerShell process and network activity using Microsoft Defender XDR Advanced Hunting.

The purpose was to confirm that PowerShell process telemetry could be observed from the authorised lab endpoint and to identify benign PowerShell activity for comparison.

## 2. Validation Environment

| Item | Details |
|---|---|
| Case Reference | `FR-HUNT-05` |
| Endpoint | `WIN11-SOC-02` |
| Security Platform | Microsoft Defender XDR |
| Investigation Method | Advanced Hunting |
| Telemetry Source | `DeviceProcessEvents` |
| Activity | Benign PowerShell spot check |
| Command Observed | `Get-Date` |

## 3. Validation Activity

A controlled, benign PowerShell spot check was performed on `WIN11-SOC-02`.

Microsoft Defender XDR Advanced Hunting was used to review the endpoint process telemetry. The live results included a PowerShell process record with a command line containing `Get-Date`.

`Get-Date` is a standard PowerShell command used to retrieve the current date and time. It was used as a benign activity for the live endpoint check.

The process telemetry provided information that could be used to examine the process, including its executable name, account context, parent process and command-line information where available.

## 4. Live Telemetry Evidence

The following screenshots provide evidence of the live PowerShell process telemetry returned for `WIN11-SOC-02`.

**Live PowerShell telemetry from WIN11-SOC-02**

![Live PowerShell telemetry from WIN11-SOC-02](../Screenshots-Sanitized/10-live-powershell-telemetry-win11-soc-02.png)

**Live PowerShell process telemetry**

![Live PowerShell process telemetry](../Screenshots-Sanitized/05-live-powershell-process-telemetry.png)

**Live PowerShell process inspection record**

![Live PowerShell process inspection record](../Screenshots-Sanitized/05-live-powershell-process-inspect-record.png)

The following screenshot provides supporting evidence of the benign `Get-Date` activity observed during the spot check.

**Benign Get-Date comparison on WIN11-SOC-02**

![Benign Get-Date comparison on WIN11-SOC-02](../Screenshots-Sanitized/11-benign-live-get-date-comparison.png)

## 5. Validation Scope

The validation focused on:

- Using the authorised endpoint `WIN11-SOC-02`.
- Performing a controlled, benign PowerShell activity.
- Confirming that live PowerShell process telemetry was available in Microsoft Defender XDR Advanced Hunting.
- Observing command-line evidence containing `Get-Date`.
- Keeping live endpoint observations separate from the supplied synthetic FinRetail investigation records.

## 6. Validation Outcome

The live endpoint spot check was completed successfully on `WIN11-SOC-02`.

Microsoft Defender XDR Advanced Hunting returned live PowerShell process telemetry, including an observation containing the benign `Get-Date` command.

This demonstrated that the endpoint was providing PowerShell process telemetry for the practical check.

The result supports the practical investigation by providing a live example of benign PowerShell activity. It does not establish that every suspicious or malicious PowerShell activity would be detected.

## 7. Scope Limitations

This validation was a controlled practical check and had a limited scope.

It does not represent:

- A full assessment of endpoint security coverage.
- A test of every PowerShell detection scenario.
- Confirmation that all malicious PowerShell activity would be detected.
- Proof that the synthetic FinRetail investigation activity occurred on the live endpoint.
- A complete assessment of Microsoft Defender XDR protection or detection-rule effectiveness.

The live endpoint evidence should therefore be interpreted only as confirmation of the observed benign process telemetry during this spot check.
