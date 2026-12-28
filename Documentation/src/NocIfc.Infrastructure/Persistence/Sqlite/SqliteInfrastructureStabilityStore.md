# `SqliteInfrastructureStabilityStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteInfrastructureStabilityStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteInfrastructureStabilityStore.cs)

SQLite adapter for [`IInfrastructureStabilityStore`](../../../NocIfc.Application/Abstractions/Reporting/IInfrastructureStabilityStore.md) over `infrastructure_stability`. `UpsertAsync` reuses one prepared `INSERT … ON CONFLICT(metric, sampled_at) DO UPDATE` (replacing availability and all three details, so a re-import without a column clears it) inside a single transaction (a report is about 100 rows, so one short write). Dates use the storage format `yyyy-MM-dd HH:mm:ss.ffffff` (UTC) and are read back as UTC.
