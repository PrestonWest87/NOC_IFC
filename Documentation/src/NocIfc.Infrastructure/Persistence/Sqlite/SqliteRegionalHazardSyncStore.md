# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRegionalHazardSyncStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRegionalHazardSyncStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRegionalHazardSyncStore.cs)

## Stored records

This infrastructure adapter owns the database side of regional feed synchronization. Its local records describe the NWS reservation snapshot, normalized hazard rows, CAP references, and persisted earthquake/wildfire alert state. It writes `geojson_cache`, `regional_hazards`, and alert-dedup fields on `system_config`.

## NWS cross-process lease and freshness

`ReserveNwsPollAsync` ensures one `nws_region` cache row exists, then conditionally claims it only when the previous attempt is at least 60 seconds old and `retry_after_at` has elapsed. The conditional SQLite update is the cross-process lease. It returns cached source JSON, last attempt/success, Retry-After, ETag, and Last-Modified regardless of whether the reservation succeeded. A denied request is `backoff` when the retry time is still future, otherwise `throttled`; either path marks persisted NWS hazards expired before returning.

`RecordNwsNotModifiedAsync` advances successful freshness, records 304/duration, clears errors/backoff, updates `last_seen_at` for current active rows, and expires rows by feed expiry. `RecordNwsFailureAsync` stores bounded error text, HTTP status, duration, and optional retry time while retaining last-good cache data; it also expires elapsed active hazards. `ClearNwsValidatorsAsync` clears ETag/Last-Modified after an unusable 304 response.

## Snapshot transaction and CAP lifecycle

`SaveNwsSnapshotAsync` atomically stores raw source JSON, Arkansas and border split layers, coverage metadata, validators, counts/freshness, CAP-derived hazard rows, and references. Before reconciliation it expires elapsed rows. References match existing IDs exactly or by slash-suffixed CAP identifier; matching active records become `superseded` or `cancelled`. Incoming hazard rows are upserted by stable `hazard_id` with event fields, `last_seen_at`, expiration/effective/onset, references, scope, and precision. Existing active alerts missing from a successful incoming snapshot are marked `inactive`; cancellation references do not reappear as new active alerts. A final expiry pass runs before commit.

## Other GeoJSON and dedup state

`SaveGeoJsonFeedAsync` upserts a successful non-NWS cache entry and status; `RecordGeoJsonFailureAsync` updates attempt/error/status/duration but does not clear the last-good `data` or `last_success_at`. Earthquake IDs and wildfire IDs/proximity JSON are stored in the shared configuration row only after their caller's delivery policy decides to persist them.

The companion [`RegionalHazardSyncClient`](../../Integrations/Weather/RegionalHazardSyncClient.md) owns HTTP, geometry, and alert selection. [`SqliteRegionalDataStore`](SqliteRegionalDataStore.md) reads the persisted cache and independently filters active NWS event types against effective/expiry time.
