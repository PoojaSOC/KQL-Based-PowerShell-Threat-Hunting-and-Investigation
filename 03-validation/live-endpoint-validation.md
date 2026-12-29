# Live Endpoint Validation

## Purpose

This document records the controlled live endpoint spot check performed to support the PowerShell threat hunting investigation.

The validation provided a practical endpoint check alongside the investigation of PowerShell process and network activity.

## Validation Environment

| Item | Details |
|---|---|
| Endpoint | `WIN11-SOC-02` |
| Security platform | Microsoft Defender XDR |
| Investigation method | Advanced Hunting |
| Activity | Benign PowerShell spot check |
| Case reference | `FR-HUNT-05` |

## Validation Activity

A controlled, benign PowerShell spot check was performed on `WIN11-SOC-02`.

The activity formed part of the practical validation for the PowerShell threat hunting investigation. It provided a live endpoint context for the investigation work conducted using Microsoft Defender XDR Advanced Hunting.

The spot check was limited to benign activity. It was not intended to simulate a malicious attack or demonstrate detection of every possible PowerShell threat.

## Validation Scope

The validation focused on:

- Using the correct endpoint for the live spot check.
- Performing a controlled, benign PowerShell activity.
- Supporting the practical investigation of PowerShell-related endpoint activity.

## Validation Outcome

The live endpoint spot check was completed on `WIN11-SOC-02`.

This validation should be considered alongside the wider investigation findings. A benign spot check does not, by itself, prove that all suspicious or malicious PowerShell activity would be detected.

## Scope Limitation

This validation records a controlled practical check. It does not represent a full assessment of endpoint security coverage, detection-rule effectiveness, or protection against all PowerShell-based threats.
