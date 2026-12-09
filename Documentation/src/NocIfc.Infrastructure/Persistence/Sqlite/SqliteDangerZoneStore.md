# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteDangerZoneStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteDangerZoneStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteDangerZoneStore.cs)

## Administrative clear operations

Implements `IDangerZoneStore` with hard-coded table allowlists. `DeleteRecordAsync` accepts only `keywords`, `feed_sources`, `users`, `roles`, or `saved_reports`. `ClearTablesAsync` accepts only `cloud_outages`, `monitored_locations`, `articles`, `extracted_iocs`, `feed_sources`, and `keywords`; duplicate table names are removed, and deleting monitored locations also clears dependent site contacts and Resource Allocation site statuses. Clearing `monitored_locations` first returns Resource Management equipment and techs at any site to the home base and resets the home base, under the acting administrator. All requested table deletes are transactional. SQL identifiers are interpolated only after allowlist validation; record IDs are bound parameters.

`ClearCrimeDataAsync`, `ClearTimelineEventsAsync`, and `ClearActiveAlertsAsync` clear their one allowed table. `ClearWeatherDataAsync` transactionally removes `regional_hazards` and `geojson_cache` and resets monitored-site SPC risk to `None`. The command/controller owns admin permissions, restore exclusion, and audit semantics.

## Scheduled retention

`RunDatabaseMaintenanceAsync(nowUtc)` uses invariant UTC cutoffs and never holds SQLite's single write lock for long: each rule deletes in 1,000-row batches (`DELETE … WHERE rowid IN (SELECT rowid … LIMIT 1000)`), each batch commits on its own, and a 50 ms pause between batches lets escalation, webhook ingestion, and other writers in first. Freed pages are then returned to the filesystem with `PRAGMA incremental_vacuum(2000)` steps (only once the migrator has enabled `auto_vacuum=INCREMENTAL`), followed by `PRAGMA optimize` and a `TRUNCATE` WAL checkpoint (if readers are active it reports busy and the next run retries). Cancellation is checked between batches, so shutdown or a restore drain stops the job promptly. Measured on a 1.6 GB database: the first purge took 480 s while a webhook stored one alert per second with no `database is locked` errors; the file shrank to 423 MB and the WAL to 0 B. Current cutoffs in the SQL are:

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

Every run, scheduled or manual, ends by atomically writing `database-maintenance-last-run.json` beside the database: start/finish time, status (`completed`, `failed` with a 500-character error, or `cancelled`), database plus WAL size before and after, and rows deleted per table. It is a file rather than a table so the cleanup adds no writes of its own and both the Worker and API see it through the shared data volume; a write failure is ignored. `GetLastDatabaseMaintenanceRun` reads it back (null when absent or unreadable).

The caller supplies UTC time and schedule; this store does not compute the job's cadence. Retention changes must update this page and operational maintenance documentation together.
