# `FiberIncidentResponseCommands.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs)

Validates stable AECC/contractor identities (create and edit share one validation; edits leave existing assignment snapshots unchanged), crew IDs for delete, assignment IDs, milestone names/timestamps, and additional route endpoints. Confirmed invalid topology is rejected; an unverified SQL source raises a distinct unavailable result before store mutation. Range ordering and active crew conflicts are rechecked transactionally by the store.
