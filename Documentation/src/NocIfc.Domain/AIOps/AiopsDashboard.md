# `AiopsDashboard`

**Source:** [`src/NocIfc.Domain/AIOps/AiopsDashboard.cs`](../../../../src/NocIfc.Domain/AIOps/AiopsDashboard.cs)

## Purpose

Defines the alert, timeline, outage, board-snapshot, and workflow-result records used by AIOps queries and mutation commands.

## Contract

- `AiopsAlertEntry` includes active/workflow flags, site mapping, timestamps, RCA fields, and the persisted raw-payload JSON used by server-side analysis.
- `AiopsTimelineEventEntry` and `AiopsRegionalOutageEntry` provide the corresponding board rows.
- `AiopsBoardSnapshot` combines alerts/events/grid/counts/locations/investigation state and an administrator marker.
- `AiopsNeedsDispatchOutcome` and `AiopsSiteResolutionOutcome` enumerate mutation results; their update records include affected-row counts.
