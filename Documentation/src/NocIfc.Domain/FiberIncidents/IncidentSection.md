# `IncidentSection.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentSection.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentSection.cs)

One incident-specific snapshot and restoration state per unique source span (stored in the legacy `gis_span_id` column). Geometry is validated RFC 7946 WGS 84, and measured length is the configured source value in meters (zero/null becomes unknown). A restored section retains its original geometry/provenance and can be shared by multiple route snapshots for the same incident. Optional `SpanNumber`/`Section` carry the source cable's span number and section for display; they are null for sections traced before they were stored.
