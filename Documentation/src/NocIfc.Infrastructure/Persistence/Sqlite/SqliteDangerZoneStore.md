# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteDangerZoneStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteDangerZoneStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteDangerZoneStore.cs)

## Administrative clear operations

Implements `IDangerZoneStore` with hard-coded table allowlists. `DeleteRecordAsync` accepts only `keywords`, `feed_sources`, `users`, `roles`, or `saved_reports`. `ClearTablesAsync` accepts only `cloud_outages`, `monitored_locations`, `articles`, `extracted_iocs`, `feed_sources`, and `keywords`; duplicate table names are removed, and deleting monitored locations also clears dependent site contacts and Resource Allocation site statuses. Clearing `monitored_locations` first returns Resource Management equipment and techs at any site to the home base and resets the home base, under the acting administrator. All requested table deletes are transactional. SQL identifiers are interpolated only after allowlist validation; record IDs are bound parameters.

`ClearCrimeDataAsync`, `ClearTimelineEventsAsync`, and `ClearActiveAlertsAsync` clear their one allowed table. `ClearWeatherDataAsync` transactionally removes `regional_hazards` and `geojson_cache` and resets monitored-site SPC risk to `None`. The command/controller owns admin permissions, restore exclusion, and audit semantics.

## Scheduled retention

`RunDatabaseMaintenanceAsync(nowUtc)` performs one transaction using invariant UTC cutoffs, then runs `PRAGMA optimize`, `PRAGMA incremental_vacuum` (effective once the migrator has enabled `auto_vacuum=INCREMENTAL`), and a `TRUNCATE` WAL checkpoint after commit, so a large purge does not leave the `-wal` file at its peak size (if readers are active the checkpoint reports busy and the next run retries). Current cutoffs in the SQL are:

| Data | Retention behavior |
|---|---|
| Articles | Low-score (<50), unpinned rows older than 3 days; all unpinned rows older than 7 days. |
| SolarWinds alerts | Resolved alerts 7 days after `resolved_at` (or `received_at` when unset). Unresolved alerts are never deleted. |
| Alert trigger counts | `alert_trigger_daily` rows older than 365 days. |
| Dashboard metric history | 7 days. |
| Regional hazards | Non-active rows older than 48 hours. |
| Regional outages / BGP anomalies | 12 hours. |
| User sessions | Rows older than the 24-hour session lifetime, or without `created_at`. |
| CISA KEV rows | 7 days by `date_added`. |
| Cloud outages | Resolved 24 hours; unresolved 14 days by `updated_at`. |
| Crime incidents | 7 days. |
| Internal risk snapshots | 30 days. |
| Timeline events | 7 days. |
| Daily Fusion reports (`daily_briefings`) | 10 days by `report_date`. |
| Daily threat scores, saved reports, account audit events | 30 days. |
| Shift logs | Soft-deleted rows 30 days after `created_at`. |
| Operational Email | Messages not `scheduled`/`active`/`processing`/`sending` and unchanged for 30 days, except ancestors of a kept message (recursive `parent_email_id` walk); delivery rows older than 30 days; deliveries and attachments of deleted messages. |
| Elastic events | 72 hours. |
| Failed-login attempts | 24 hours. |
| Password reset tokens | Used/expired tokens older than 30 days. Pending reset requests older than 30 days become expired; terminal/unmatched requests are deleted after 90 days. |
| Recovery-email changes | Expired pending-verification rows become expired; terminal rows are deleted after 90 days. |
| Extracted IOCs | Orphans whose article no longer exists are deleted. |

The caller supplies UTC time and schedule; this store does not compute the job's cadence. Retention changes must update this page and operational maintenance documentation together.
