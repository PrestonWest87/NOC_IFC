# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteFailedLoginAlertStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFailedLoginAlertStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFailedLoginAlertStore.cs)

## Contract

Implements `IFailedLoginAlertStore.RecordAsync`, which atomically records an unsuccessful login and claims a notification when application settings enable it. Disabled/missing configuration, invalid recipient lists, or empty normalized recipients produce no alert.

## Threshold and deduplication

Recipients are normalized through `EmailAddressRules`. The threshold defaults to five when stored as zero and is clamped to 2–100; the time window defaults to five minutes and is clamped to 1–60. Usernames are Unicode-sanitized/truncated to 128 runes; source IP is stored only when it parses as an IP address. Attempts older than 24 hours are deleted during record. Recent attempts in the configured window are returned in time/ID order. Once the threshold is met, a conditional `system_config` update claims the alert only if the previous claim is outside the same window; this is the cross-request/process deduplication point.

The method returns the recipient list and attempt evidence only to the caller that successfully claims the alert. SMTP is deliberately not called in this store; the authentication flow queues the notification and uses the active sender. A failure to claim commits the recorded attempt but returns `null`.
