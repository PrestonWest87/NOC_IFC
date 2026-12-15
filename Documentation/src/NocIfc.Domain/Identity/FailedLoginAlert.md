# `FailedLoginAlert`

**Source:** [`src/NocIfc.Domain/Identity/FailedLoginAlert.cs`](../../../../src/NocIfc.Domain/Identity/FailedLoginAlert.cs)

## Purpose

Describes a failed-login notification after the configured threshold is reached. The alert store records the attempts; application code formats and sends the notification.

## Contract

`FailedLoginAlert` contains normalized recipients, threshold/window, trigger time, and the recent `FailedLoginAttemptEntry` list. Each attempt includes submitted username, optional source IP, and timestamp. Passwords are intentionally absent.
