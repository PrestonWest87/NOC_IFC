# `SchedulerSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/SchedulerSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/SchedulerSettingsCommands.cs)

## Purpose

Defines the canonical job registry, returns persisted/default schedule snapshots, and validates schedule updates before saving revisions.

## Registry contract

| Job | Default | Bounds | Disable? | Startup run? |
|---|---|---|---:|---:|
| `tiered_alert_escalation` | 1 minute | 1–5 minutes | No | Yes |
| `rss_fetch` | 5 minutes | 3–30 minutes | Yes | Yes |
| `article_enrichment` | 3 minutes | 1–30 minutes | Yes | No |
| `maintenance_expiry` | 5 minutes | 1–30 minutes | Yes | Yes |
| `resource_off_duty_expiry` | 1 minute | fixed at 1 minute | No | Yes |
| `telemetry_sync` | 6 minutes | 3–60 minutes | Yes | Yes |
| `elastic_sync` | 6 minutes | 5–120 minutes | Yes | Yes |
| `nws_alerts` | 1 minute | fixed at 1 minute | No | Yes |
| `regional_hazards` | 7 minutes | 5–60 minutes | Yes | Yes |
| `cloud_outages` | 8 minutes | 5–60 minutes | Yes | Yes |
| `crime_fetch` | 10 minutes | 5–60 minutes | Yes | Yes |
| `dashboard_metric_history` | 15 minutes | 5–60 minutes | Yes | Yes |
| `database_maintenance` | 60 minutes | 15–240 minutes | Yes | No |
| `internal_risk` | 2 hours | 1–24 hours | Yes | Yes |
| `rolling_summary` | 30 minutes | 15–360 minutes | Yes | No |
| `internal_brief` | 3 hours | 1–12 hours | Yes | Yes |
| `unified_brief` | 6 hours | 2–24 hours | Yes | Yes |
| `cisa_kev` | 7 hours | 4–24 hours | Yes | Yes |
| `global_brief` | 02:00 daily America/Chicago | fixed type/time zone | Yes | Yes |
| `daily_email_brief` | 07:00 daily America/Chicago | fixed type/time zone | Yes | No |
| `daily_fusion_report` | 06:00 daily America/Chicago | fixed type/time zone | Yes | No |
| `operational_email_queue` | 1 minute | fixed at 1 minute | No | No |
| `database_backup` | Sunday 00:00 America/Chicago | fixed type/time zone | No | No |

## Update behavior

`GetAsync` combines registry metadata with stored overrides and revision state. `SaveAsync` rejects unknown keys, changed schedule types/units, out-of-range intervals, invalid `HH:mm`, non-Central time zones, and invalid weekdays. Safety jobs cannot be disabled. A successful store save increments the persisted revision; `SchedulerWorker` applies it without restarting.
