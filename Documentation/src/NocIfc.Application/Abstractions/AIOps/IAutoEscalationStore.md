# `IAutoEscalationStore`

**Source:** [`src/NocIfc.Application/Abstractions/AIOps/IAutoEscalationStore.cs`](../../../../../src/NocIfc.Application/Abstractions/AIOps/IAutoEscalationStore.cs)

## Purpose

Persists deduplication/cooldown state for scheduled ticket and on-page escalation.

## Contract

The queries distinguish node cooldown from a prior page for a site/node/alert. `MarkTicketedAsync` marks an alert set after successful ticket delivery. `MarkPageSentAsync` records one page for the target site/node/alert at a supplied UTC time; delivery decisions and business-hour rules remain in `TieredAlertEscalationCommands`.
