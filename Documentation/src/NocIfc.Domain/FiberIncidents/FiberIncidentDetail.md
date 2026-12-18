# `FiberIncidentDetail.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/FiberIncidentDetail.cs`](../../../../src/NocIfc.Domain/FiberIncidents/FiberIncidentDetail.cs)

Read model for one incident: root plus route snapshots, sections, route membership/points, circuit snapshots, counted crew groups, and append-only timeline. It is assembled on demand by the SQLite adapter; company/type labels on groups are immutable snapshots rather than mutable reference-directory joins.
