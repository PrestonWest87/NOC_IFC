# `IncidentRouteSnapshot.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentRouteSnapshot.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentRouteSnapshot.cs)

Records one confirmed or pending route query, its `INITIAL`/`ADDITIONAL` kind, splice endpoints, source revision/table snapshot, retrieval time, and source-measured total length. Only a connected route from validated source topology may be marked `READY`.
