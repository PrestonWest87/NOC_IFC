# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatStatusStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatStatusStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatStatusStore.cs)

## Threat telemetry read model

Implements `IThreatStatusStore` for cloud incidents, perimeter crime, and Microsoft 365 status.

- `GetCloudOutagesAsync(activeOnly, updatedAfterUtc)` returns rows updated since the cutoff **or** maintenance notices whose window has not yet ended (however long ago they were posted), optionally only unresolved ones, newest first. Rows include `is_maintenance`, `window_start`, and `window_end`.
- `GetRecentCrimesAsync(maxDistance, occurredAfterUtc)` filters crime by timestamp/distance, newest first; category/response mapping is done by the query feature.
- `GetMicrosoft365StatusAsync(updatedAfterUtc)` combines singleton feed freshness/error/status, saved `cloud_outages` job enabled/interval configuration, and up to 100 unresolved Microsoft 365 incidents since cutoff.

All three are read-only. The query layer validates lookback/limit, maps service/status codes, and enforces page/tab permissions. The job snapshot reflects an explicitly persisted scheduler row; when absent, the application registry supplies its default.
