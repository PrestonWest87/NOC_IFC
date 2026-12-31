# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteCloudStatusSyncStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteCloudStatusSyncStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteCloudStatusSyncStore.cs)

## Transactional provider reconciliation

`ReconcileAsync` stores Microsoft 365 feed-attempt state and reconciles provider incidents in one transaction.

Incidents with `ExternalId` match by provider/external ID. Other providers match by provider/title/update timestamp. AWS RSS item IDs and Microsoft 365 incident IDs use the external-ID path. New rows are inserted with `INSERT OR IGNORE`.

Existing Microsoft 365 rows and AWS rows with an external ID update service, title, description, link, status, resolution, and timestamp only when the incoming timestamp is at least as recent as the stored timestamp.

For other existing non-Microsoft rows without an external ID, the store updates the maintenance flag/window from the incoming item. It marks an active row resolved when the source reports resolution. It does not update other metadata on this path.

New rows store `is_maintenance`, `window_start`, and `window_end`.

Every reconciliation, including a poll with no usable feed entries, applies the shared U.S.-location rule to all stored providers and removes rows without explicit U.S. location evidence. It then removes exact duplicate unkeyed rows: provider, title, description, link, resolution/status, and maintenance-window fields must match, while `updated_at` and the derived service label may differ. The newest timestamp/ID is retained. An unkeyed row matching a keyed row on those source/status fields is removed, but rows with distinct non-empty source IDs are never merged. The returned counts distinguish out-of-scope removals from duplicate removals. Because this runs inside the `cloud_outages` job, cleanup occurs on every normal cloud poll (default interval: eight minutes).

Microsoft 365 feed state uses singleton ID 1. Attempt/error/status/duration are refreshed each call; last-success advances only when a successful success timestamp is supplied, so failures retain last-good time. Resolved incidents older than the supplied purge cutoff, and maintenance notices whose window ended before it (even if the feed never said completed), are deleted in the same commit. The provider client isolates network/parse failures and returns an outcome; this store is not an HTTP adapter.

## Related code

- [`CloudStatusSyncClient`](../../Integrations/Threat/CloudStatusSyncClient.md) parses fixed RSS/Atom feeds and maps status codes.
- [`SqliteThreatStatusStore`](SqliteThreatStatusStore.md) provides the display projection/freshness snapshot.
