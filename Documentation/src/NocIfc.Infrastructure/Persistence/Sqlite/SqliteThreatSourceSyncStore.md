# `SqliteThreatSourceSyncStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatSourceSyncStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatSourceSyncStore.cs)

## Purpose

Implements `IThreatSourceSyncStore` over `threat_source_sync_state`.

`UpsertAsync` uses a single SQLite upsert keyed by `source_key`; read methods return one or all latest states. Application and database validation bound source kind/key, failure kind, status code, duration, and item counts. Timestamps use the shared naive-UTC storage format; no raw provider response or exception text is persisted.
