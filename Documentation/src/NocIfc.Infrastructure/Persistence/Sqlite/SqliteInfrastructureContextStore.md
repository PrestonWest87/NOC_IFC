# `SqliteInfrastructureContextStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteInfrastructureContextStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteInfrastructureContextStore.cs)

SQLite implementation of [`IInfrastructureContextStore`](../../../NocIfc.Application/Abstractions/Reporting/IInfrastructureContextStore.md). Read-only; it writes nothing. "Open during the window" means started before the window's end and not ended before its start.

- Alerts: `solarwinds_alerts` left-joined to `monitored_locations` on `mapped_location`, open by `received_at`/`resolved_at`. Grouped by site and `event_category` with device types, counts, unresolved count, and first/last received and last resolved times; the `MaxAlertGroups` (40) largest groups. A site-type scope keeps only alerts mapped to sites of those types, as on the AIOps board; with no scope, unmapped alerts appear as "Unmapped node <name>".
- Maintenance: sites with `under_maintenance = 1` now, in the same site-type scope, with reason and ETR (at most 20). The flag has no history.
- Fiber incidents: `fiber_incidents` open by `started_at_utc`/`closed_at_utc` (at most 20), with A/Z locations and closure reason.
- Weather: `regional_hazards` in effect by `effective_at` (or onset, sent, updated) and `event_ending_at` (or `expires_at`), excluding cancelled and superseded messages, most severe first (at most 30).
- Operational Emails: `operational_emails` with `last_sent_at` from 14 days before the window to its end, newest first (at most 40). BCC copies, the other company messages of a fan-out group (only the group's first message is kept), unsent rows, and the Morning Report are left out. `fields_json` is read as string values by key; a malformed snapshot yields no fields. Notices are selected by send time because maintenance is announced ahead; the brief reads each notice's own start/end fields.
- Shift logs: `shift_logs` not deleted, `created_at` inside the window, oldest first (at most 30), in the role scope. Generated `End of Day` and `End of Week` rollups are left out because they summarize other entries.
