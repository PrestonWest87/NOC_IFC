# `SqliteInfrastructureStabilityStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteInfrastructureStabilityStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteInfrastructureStabilityStore.cs)

SQLite adapter for [`IInfrastructureStabilityStore`](../../../NocIfc.Application/Abstractions/Reporting/IInfrastructureStabilityStore.md) over `infrastructure_stability` and `infrastructure_stability_devices`.

- `UpsertAsync` runs in one transaction. Each distinct (metric, node, interface) is upserted once into `infrastructure_stability_devices` (`ON CONFLICT … DO UPDATE SET description … RETURNING id`, cached for the batch); each sample then uses one prepared `INSERT … ON CONFLICT(device_id, sampled_at) DO UPDATE` (replacing availability and all three details, so a re-import without a column clears it). It then deletes metric-level rows (null `device_id`) for any metric and hour that now has device rows, samples before `deleteBeforeUtc`, and devices left without samples.
- `GetHourlyAveragesSinceAsync` groups by metric and hour in SQL (`avg` skips nulls), so the dashboard reads about 24 rows per metric and day however many devices report.
- `GetDevicesAsync` aggregates one metric's devices over `(from, to]`: hours, averages, and the lowest availability with its hour (SQLite's bare-column rule for a single `min()`), lowest average first. `Site` is the `mapped_location` of the newest `solarwinds_alerts` row whose `node_name` equals the device's node.

Dates use the storage format `yyyy-MM-dd HH:mm:ss.ffffff` (UTC) and are read back as UTC.
