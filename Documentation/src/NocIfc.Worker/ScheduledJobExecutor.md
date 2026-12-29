# `NocIfc.Worker/ScheduledJobExecutor.cs`

**Source:** [`src/NocIfc.Worker/ScheduledJobExecutor.cs`](../../../src/NocIfc.Worker/ScheduledJobExecutor.cs)

## Runtime role

This internal dispatcher maps the persisted scheduler registry key to one application operation. `IsSupported` is also used by `SchedulerWorker` to reject a registry/handler mismatch before any job is run.

## Job dispatch

| Registry key | Operation |
|---|---|
| `operational_email_queue` | Process up to 25 due messages at the current UTC time. |
| `database_backup` | Create an encrypted backup labeled `scheduled`. |
| `rss_fetch`, `article_enrichment` | Ingest feeds and enrich up to 25 articles. |
| `cisa_kev`, `cloud_outages`, `crime_fetch` | Synchronize the CISA KEV catalog, U.S.-scoped cloud-status feeds (and log any out-of-scope/duplicate cleanup), or perimeter incidents. |
| `nws_alerts`, `regional_hazards`, `telemetry_sync` | Poll NWS alerts, other regional hazards, or power/BGP/IODA telemetry. |
| `elastic_sync` | Refresh the Elastic event cache over a 24-hour window. |
| `dashboard_metric_history` | Store the current Operational metrics in this hour's history row (`DashboardQueries.RecordMetricSampleAsync`). |
| `database_maintenance`, `maintenance_expiry` | Apply bounded retention/maintenance cleanup or clear expired site maintenance. |
| `resource_off_duty_expiry` | Return due OFF_DUTY technicians to AVAILABLE and audit the system change. |
| `tiered_alert_escalation` | Evaluate ticket/page actions; log only when delivery occurred. |
| `internal_risk`, `rolling_summary` | Persist internal risk scoring or refresh the rolling AIOps briefing. |
| `internal_brief`, `unified_brief`, `global_brief` | Generate the corresponding saved brief. |
| `daily_fusion_report`, `daily_email_brief` | Generate the daily report or broadcast the Unified Brief to configured recipients. |

## Failure semantics

The dispatcher awaits asynchronous work and lets failures propagate to `SchedulerWorker`, which logs the failed job and continues the scheduler. Brief-generation results are checked by `RequireSuccessAsync`; a failed generation becomes an exception so it is not reported as a successful scheduled run. Daily Fusion and daily email results are similarly checked. No success is inferred from a missing result. Console messages are limited to useful non-zero outcomes such as processed queue items, cloud-status cleanup, synchronized telemetry, or sent escalations.

The final `NotSupportedException` is a defensive guard. A missing handler is also caught during Worker startup by the registry validation, before schedules are activated.

## Related code

- [`SchedulerWorker`](SchedulerWorker.md) supplies a scoped service provider for each execution and enforces per-key single-flight behavior.
- [Scheduler guide](../../SCHEDULER.md) records schedule defaults, time zones, startup policy, and non-disableable jobs.
