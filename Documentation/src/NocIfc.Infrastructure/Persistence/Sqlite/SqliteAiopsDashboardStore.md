# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsDashboardStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsDashboardStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsDashboardStore.cs)

## Read models and site scoping

Implements `IAiopsDashboardStore` over `solarwinds_alerts`, `timeline_events`, `regional_outages`, and `monitored_locations`.

- `GetUnresolvedAlertsAsync` reads unresolved, uncorrelated alerts; `GetActiveAlertsAsync` reads unresolved alerts after a receive-time cutoff, including correlated ones. Both filter by the supplied allowed-site set; an explicitly empty set returns no rows.
- `GetTimelineEventsAsync` validates limit 1–500, applies optional site names, orders newest first, and sanitizes message text by dropping non-BMP runes and literal `?` before returning it.
- `GetUnresolvedOutagesAsync` returns all unresolved regional outages newest first. Outages are global provider events; this method has no site-name filter.
- `GetActiveIssueCountsAsync` counts unresolved SolarWinds rows by non-null mapped site with the same optional site-scope semantics.

The shared `AddSiteFilter` binds sorted site names as separate parameters; it never interpolates user-provided site values.

## Workflow writes

- `AcknowledgeAlertsAsync` marks selected rows correlated, clears needs-dispatch, and records actor/time.
- `CanAccessAlertIdsAsync` verifies every positive distinct ID maps to an allowed site; `null` scope means unrestricted, while an empty scope denies any nonempty alert set.
- `SetClusterDispatchAsync` writes dispatch flag/actor/time and clears needs-dispatch.
- Both cluster update paths pre-read all selected IDs/site names inside a transaction, reject the whole operation on any out-of-scope/missing-site row, then update alerts and each distinct site's `status_modified_*` metadata. This prevents a mixed-scope batch from partially applying.
- `SetSiteNeedsDispatchAsync` requires an existing site, enforces scope, and when enabling requires at least one active uncorrelated site alert. Enabling also clears `is_dispatched`; disabling clears only `needs_dispatch`. The site status-modification actor/time is updated transactionally.
- `SetSiteMaintenanceAsync` updates maintenance fields and modifier metadata; clearing maintenance forcibly nulls ETR/reason.
- `ResolveSiteAsync` resolves every unresolved alert at an authorized site and clears needs-dispatch. It records modifier metadata and a User/Resolution timeline event only when at least one alert changed; zero-alert resolution is an idempotent no-op result.
- `ResolveAlertAsync` checks alert site scope, resolves the selected ID, clears needs-dispatch, and records a User/Resolution timeline event. A nonpositive ID is treated as an already-satisfied no-op. The application command validates alert/node consistency and response semantics.

This adapter persists workflow state only. Permission checks, maintenance ETR/date validation, complete alert-set validation, and WebSocket publication are in application/API handlers. See [`AiopsDashboardQueries`](../../../NocIfc.Application/Features/AIOps/AiopsDashboardQueries.md), [`AiopsTicketCommands`](../../../NocIfc.Application/Features/AIOps/AiopsTicketCommands.md), and [AIOps data flow](../../../../architecture/DATA_FLOWS.md).
