# `IncidentRoutePoint.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentRoutePoint.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentRoutePoint.cs)

Point snapshot for a route's splice points and handholes. Stable source ID (stored in the legacy `gis_feature_id` column), kind/name, optional route sequence/span association, validated WGS 84 geometry, and source revision are retained for selection, restoration, and KMZ export.
