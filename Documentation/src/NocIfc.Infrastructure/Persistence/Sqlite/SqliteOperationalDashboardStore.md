# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalDashboardStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalDashboardStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalDashboardStore.cs)

## Read model

Implements `IOperationalDashboardStore` for dashboard metrics, active regional hazards, threat trends, and saved brief snapshots.

- `GetMetricsAsync` counts:
  - scored HIGH/CRITICAL articles published since the cutoff;
  - active KEVs whose remediation `due_date` is today (UTC) or later, regardless of when they were added;
  - active, effective, unexpired hazards updated since the cutoff;
  - unresolved cloud incidents updated since the cutoff, excluding planned-maintenance notices.
- `RecordMetricSampleAsync` upserts one `dashboard_metric_history` row per UTC hour, raising each count to the new value when higher (`MAX`), so the row keeps the hour's peak. `GetMetricHistoryAsync` returns the rows since a cutoff, oldest first, with the hour read as UTC.
- `GetHazardsAsync` returns active hazards updated no later than supplied `nowUtc`, not expired and already effective, newest updates first with ID as a stable tie-break, and a caller-provided limit. It includes CAP timestamps/references and Arkansas/border coverage scope/precision.
- `GetThreatTrendsAsync` returns daily cyber/physical points since the requested date in ascending order.
- `GetBriefsAsync` projects saved rolling, global, internal, and unified briefs/timestamps plus last global/internal risk from the first configuration row; no row returns `null`.
- `SaveUnifiedBriefAsync`, `SaveGlobalBriefAsync`, and `SaveInternalBriefAsync` update the stored brief and time and return whether the config row existed.

The store does not authorize users or filter saved brief fields by tab. `DashboardQueries` applies access and failure-notice rules before constructing responses. NWS active views must respect expiry/effective fields even when a cached snapshot is served between polls.
