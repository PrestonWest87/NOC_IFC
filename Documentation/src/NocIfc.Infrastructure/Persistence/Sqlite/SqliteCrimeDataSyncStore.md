# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteCrimeDataSyncStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteCrimeDataSyncStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteCrimeDataSyncStore.cs)

## Persistence contract

`SaveNewIncidentsAsync` deduplicates input IDs in memory, inserts with `INSERT OR IGNORE`, initializes `is_alert_dispatched=0`, deletes rows older than the caller's retention cutoff, and commits the insert/prune operation atomically. The returned count is only newly inserted incidents.

`GetUndispatchedHighSeverityAsync(maxDistanceMiles)` returns undispatched rows whose distance is within the bound and severity text contains `High`, oldest first. `MarkAlertDispatchedAsync` records one incident's delivery flag only after the sender reports success. The store does not decide geocoding, severity, recipients, or alert message content; [`CrimeDataSyncClient`](../../Integrations/Threat/CrimeDataSyncClient.md) owns those steps.
