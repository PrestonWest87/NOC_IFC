# `FiberIncidentDetail.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/FiberIncidentDetail.cs`](../../../../src/NocIfc.Domain/FiberIncidents/FiberIncidentDetail.cs)

Read model for one incident: root plus route snapshots, sections, route membership/points, circuit snapshots, crew assignments, and append-only timeline. It is assembled on demand by the SQLite adapter; it contains no mutable reference-directory joins.
