# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteAutoEscalationStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAutoEscalationStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAutoEscalationStore.cs)

## Escalation state persistence

Implements `IAutoEscalationStore` for SolarWinds ticket/page markers and monitored-site modification metadata.

- `IsNodeOnCooldownAsync` searches another alert for the same node (and optional exact site) whose successful dispatch is inside the cutoff or whose ticket flag was received inside the cutoff. Blank node names never enter cooldown.
- `MarkTicketedAsync` deduplicates positive IDs, transactionally marks non-resolved alerts ticketed, and returns changed-row count.
- `IsNodePagedAsync` checks one alert when node is blank or any unresolved matching node/site with a non-null `onpage_sent_at` otherwise.
- `MarkPageSentAsync` transactionally stamps all eligible matching unresolved alert rows (or a single ID when node is blank) and the site's `last_escalation_ticket`. Despite its legacy name, that column records the last on-call page and drives the after-hours site cooldown. The method name/column are the persisted dedupe contract; page decision policy/destination are in `TieredAlertEscalationCommands`.

The store records state after the caller reports successful delivery; it does not send email or derive SLA/business-hour policy. Timestamps use invariant UTC-format strings.
