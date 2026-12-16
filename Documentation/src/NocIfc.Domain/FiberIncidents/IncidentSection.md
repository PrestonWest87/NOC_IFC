# `IncidentSection.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentSection.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentSection.cs)

One incident-specific snapshot and restoration state per unique GIS span. Geometry is validated RFC 7946 WGS 84, and measured length is the source meters value (zero/null becomes unknown). A restored section retains its original geometry/provenance and can be shared by multiple route snapshots for the same incident.
