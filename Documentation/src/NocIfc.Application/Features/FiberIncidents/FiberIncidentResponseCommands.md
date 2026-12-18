# `FiberIncidentResponseCommands.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs)

Validates company/type names, crew counts and lead names, group IDs and milestone names, and additional route endpoints. Milestone timestamps are server-assigned; Released is terminal and does not require work completion. Confirmed invalid topology is rejected; an unverified SQL source raises a distinct unavailable result before store mutation. Group uniqueness, release state, and range ordering are rechecked transactionally by the store.
