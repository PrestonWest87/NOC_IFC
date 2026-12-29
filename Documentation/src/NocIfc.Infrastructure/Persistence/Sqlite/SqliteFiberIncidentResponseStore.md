# `SqliteFiberIncidentResponseStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentResponseStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentResponseStore.cs)

Partial implementation of `SqliteFiberIncidentStore` for appending reference-directory circuit snapshots, connected additional routes, splice-range restoration, and timeline notes. Each mutation rechecks the active incident and child IDs inside its transaction, appends timeline and non-sensitive audit rows, and reloads detail before commit. Circuit additions preserve selection order and reject already-linked rows or duplicate circuit snapshots. Range restoration validates route point order before a single set-based update. Counted group assignment and server-timestamped milestones are handled by [`SqliteFiberIncidentCompanyStore`](SqliteFiberIncidentCompanyStore.md).
