# `IncidentCommunicationCommands.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/IncidentCommunicationCommands.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/IncidentCommunicationCommands.cs)

Creates factual drafts and Fiber-contact suggestions, validates editable company/recipient snapshots within the 200,000-character request bound, builds per-company circuit-only previews, and persists the send attempt before delivery. It delegates each group to `IIncidentOperationalEmailSender`, whose production adapter calls `OperationalEmailSendCommands`; delivery IDs/statuses are appended for retries, and audit details omit recipients and message text.
