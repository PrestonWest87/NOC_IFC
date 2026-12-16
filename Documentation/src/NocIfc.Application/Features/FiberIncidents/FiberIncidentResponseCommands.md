# `FiberIncidentResponseCommands.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs)

Validates stable AECC/contractor identities, assignment IDs, milestone names/timestamps, and additional route endpoints. Confirmed invalid topology is rejected; unverified GIS raises a distinct unavailable result before store mutation. Range ordering and active crew conflicts are rechecked transactionally by the store.
