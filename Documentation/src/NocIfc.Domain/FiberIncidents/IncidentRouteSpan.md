# `IncidentRouteSpan.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentRouteSpan.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentRouteSpan.cs)

Ordered join between a route snapshot and an incident-owned section. `(route_snapshot_id, incident_section_id)` is the key and route sequence is unique per snapshot; the same incident section may participate in later routes without duplicating restoration state.
