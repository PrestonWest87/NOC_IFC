# `IFailedLoginAlertStore`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IFailedLoginAlertStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IFailedLoginAlertStore.cs)

## Purpose

Records a failed login attempt and returns an alert snapshot when configured notification thresholds are reached.

## Contract

`RecordAsync` receives submitted username and optional source IP, sanitizes and stores attempt evidence, and may return `null` when alerts are disabled, below threshold, or rate-limited. This interface is alerting only; it does not block or throttle authentication.
