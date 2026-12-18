# `FiberIncidentClosureCommands.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentClosureCommands.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentClosureCommands.cs)

Requires explicit confirmation and a bounded reason when unresolved spans remain, builds a deterministic factual brief and KMZ from saved snapshots, then calls the store to atomically close/timeline/audit/archive. Retry uses saved geometry first; if none exists it requests the stored original endpoints from the currently verified network-source port and passes transient geometry to the artifact writer without saving route changes. An unavailable source retry records a non-sensitive outcome and returns 503 without replacing the prior artifact.
