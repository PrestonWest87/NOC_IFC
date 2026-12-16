# `IncidentRouteSnapshot.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentRouteSnapshot.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentRouteSnapshot.cs)

Records one confirmed or pending route query, its `INITIAL`/`ADDITIONAL` kind, splice endpoints, GIS revision/link snapshot, retrieval time, and source-measured total length. Only an authoritative connected route may be marked `READY`.
