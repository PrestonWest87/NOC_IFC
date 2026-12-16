# `SqliteFiberIncidentClosureStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentClosureStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentClosureStore.cs)

Partial incident-store implementation for cursor-paged closed history, atomic close plus artifact upsert, KMZ download metadata, and artifact-only retry. Closure checks the incident update timestamp and unresolved-work confirmation, writes closure/artifact timeline and audit events, and commits even when the artifact state is unavailable. Retry validates byte count/checksum/20 MiB before upsert and does not update closed incident or section state; an unavailable GIS retry records a timeline/audit outcome while preserving the previous artifact row.
