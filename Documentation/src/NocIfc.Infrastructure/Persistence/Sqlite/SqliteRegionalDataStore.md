# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRegionalDataStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRegionalDataStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRegionalDataStore.cs)

## Read contract

Implements `IRegionalDataStore` over `geojson_cache` and `regional_hazards`.

- `GetGeoJsonLayersAsync` returns cached JSON by requested feed name; an empty request avoids opening SQLite. Feed names are bound individually, not interpolated into SQL.
- `GetGeoJsonFeedStatusesAsync` returns last update/attempt/success/error, HTTP status, duration, retry time, feature count, and coverage summary for requested feeds in stable name order.
- `GetActiveNwsEventTypesAsync(nowUtc)` returns distinct sorted hazard types only when persisted status is active, `expires_at` is absent/future, and `effective_at` is absent/current-or-past.

This adapter is a read projection only; it does not fetch, filter, reconcile, or rewrite GeoJSON. Timestamp representation is invariant microsecond text. [`RegionalDataQueries`](../../../NocIfc.Application/Features/Regional/RegionalDataQueries.md) decides which layers to expose for the caller's authorized view.
