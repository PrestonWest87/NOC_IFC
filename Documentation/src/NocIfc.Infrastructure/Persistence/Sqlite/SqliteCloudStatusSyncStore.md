# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteCloudStatusSyncStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteCloudStatusSyncStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteCloudStatusSyncStore.cs)

## Transactional provider reconciliation

`ReconcileAsync` stores the Microsoft 365 feed-attempt state and reconciles each provider's incident rows within one transaction. Incidents with `ExternalId` match by provider/external ID; other providers use provider/title/update timestamp. New rows are inserted with `INSERT OR IGNORE`. Generic provider incidents move from active to resolved when the source reports resolution; other metadata is not rewritten on that path. Microsoft 365 rows update mutable service/title/description/link/status fields only when the incoming update timestamp is at least as recent as the stored one.

Microsoft 365 feed state uses singleton ID 1. Attempt/error/status/duration are refreshed each call; last-success advances only when a successful success timestamp is supplied, so failures retain last-good time. Resolved incidents older than the supplied purge cutoff are deleted in the same commit. The provider client isolates network/parse failures and returns an outcome; this store is not an HTTP adapter.

## Related code

- [`CloudStatusSyncClient`](../../Integrations/Threat/CloudStatusSyncClient.md) parses fixed RSS/Atom feeds and maps status codes.
- [`SqliteThreatStatusStore`](SqliteThreatStatusStore.md) provides the display projection/freshness snapshot.
