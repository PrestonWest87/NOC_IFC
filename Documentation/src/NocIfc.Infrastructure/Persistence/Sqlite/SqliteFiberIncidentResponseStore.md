# `SqliteFiberIncidentResponseStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentResponseStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentResponseStore.cs)

Partial implementation of `SqliteFiberIncidentStore` for crew identities/assignments, ordered milestones, connected additional routes, splice-range restoration, and notes. Each mutation rechecks active incident/child IDs inside its transaction, appends timeline and non-sensitive audit rows, and reloads detail before commit. Range restoration validates route point order before a single set-based update; crew reuse checks incomplete assignments across active incidents.
