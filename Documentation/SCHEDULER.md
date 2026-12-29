# C# Worker Scheduler

## Source of truth

The active scheduler is `SchedulerWorker` in `src/NocIfc.Worker/`. Job definitions, defaults, intervals, bounds, Central-time schedules, startup policy, and whether a job can be disabled are in `SchedulerSettingsCommands.Registry`. Each key must have a handler in `ScheduledJobExecutor`; startup fails if a registry entry is unhandled.

## Job registry

| Key | Default schedule | Bounds | Disable? | Startup run? | Handler |
|---|---|---:|---:|---:|---|
| `tiered_alert_escalation` | 1 min | 1–5 min | No | Yes | Tiered ticket/page escalation |
| `rss_fetch` | 5 min | 3–30 min | Yes | Yes | RSS fetch/score/store/dedup |
| `article_enrichment` | 3 min | 1–30 min | Yes | No | Public article text extraction |
| `maintenance_expiry` | 5 min | 1–30 min | Yes | Yes | Clear expired site maintenance |
| `resource_off_duty_expiry` | 1 min | fixed 1 min | No | Yes | Return techs to AVAILABLE after their scheduled OFF_DUTY end |
| `telemetry_sync` | 6 min | 3–60 min | Yes | Yes | Power/BGP/IODA telemetry |
| `elastic_sync` | 6 min | 5–120 min | Yes | Yes | Refresh high-severity Elastic events |
| `nws_alerts` | 1 min | fixed 1 min | No | Yes | Combined Arkansas/border NWS alerts |
| `regional_hazards` | 7 min | 5–60 min | Yes | Yes | SPC, USGS, wildfire feeds |
| `cloud_outages` | 8 min | 5–60 min | Yes | Yes | U.S.-scoped cloud/Microsoft 365 status; purge out-of-scope rows and exact duplicates each run |
| `crime_fetch` | 10 min | 5–60 min | Yes | Yes | Little Rock CAD/geocode/proximity alerts |
| `dashboard_metric_history` | 15 min | 5–60 min | Yes | Yes | Record the Operational dashboard metrics into the hour's history row (hourly peak) |
| `database_maintenance` | 60 min | 15–240 min | Yes | No | Retention and SQLite maintenance |
| `internal_risk` | 2 hours | 1–24 hours | Yes | Yes | Internal asset/CVE scoring |
| `rolling_summary` | 30 min | 15–360 min | Yes | No | Shift handoff summary |
| `internal_brief` | 3 hours | 1–12 hours | Yes | Yes | Internal asset risk brief |
| `unified_brief` | 6 hours | 2–24 hours | Yes | Yes | Cyber/physical unified brief |
| `cisa_kev` | 7 hours | 4–24 hours | Yes | Yes | CISA KEV catalog sync |
| `global_brief` | Daily 02:00 Central | fixed | Yes | Yes | US critical-infrastructure brief |
| `daily_email_brief` | Daily 07:00 Central | fixed | Yes | No | Broadcast latest Unified Brief |
| `daily_fusion_report` | Daily 06:00 Central | fixed | Yes | No | Generate prior Central calendar day |
| `operational_email_queue` | 1 min | fixed 1 min | No | No | Claim/send persisted email queue |
| `database_backup` | Sunday 00:00 Central | fixed | No | No | Encrypted full SQLite backup |

## Runtime behavior

- The Worker waits for SQLite readiness before scheduling. As soon as a restore request is active it pauses new work, publishes process status, and drains running jobs before the live database is replaced.
- The scheduler polls saved settings revisions every 30 seconds; the main loop checks due jobs every 500 ms and reports a heartbeat every 2 seconds.
- Startup jobs are submitted in four ordered groups, separated by 30 seconds. Daily/weekly jobs use `America/Chicago`; `SchedulerScheduleClock` resolves DST gaps/overlaps deterministically.
- `_running` is keyed by job name: the same job never overlaps itself. Different jobs may run concurrently.
- A failed job is logged and removed from the running set; the scheduler loop continues. A new persisted settings revision is applied without restarting the Worker.
- RSS, CISA KEV, and crime fetch commands persist the latest attempt/success, item counts, and bounded failure kind in `threat_source_sync_state`; risk assessments classify these records against the active job interval, so a healthy empty poll is distinct from failure and stale data.
- `tiered_alert_escalation`, `resource_off_duty_expiry`, `nws_alerts`, `operational_email_queue`, and `database_backup` cannot be disabled. Registry bounds are enforced before settings are saved.

## Restore interaction

An active restore pauses job starts before the API enters maintenance, then waits for active Worker job scopes to drain. The scheduler reloads settings and re-establishes startup runs after restore markers clear. The queue/restore status contracts are in `src/NocIfc.Application/Abstractions/BackupRestore/IRestoreMaintenanceControl.cs`.

## Change procedure

When adding or changing a job, update the registry, `ScheduledJobExecutor`, Worker dependency registrations, focused schedule/executor tests, and the per-file pages for those source files. Keep the job key stable across API settings and persisted SQLite records.
