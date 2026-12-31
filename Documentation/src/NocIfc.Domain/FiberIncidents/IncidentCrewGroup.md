# `IncidentCrewGroup.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentCrewGroup.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentCrewGroup.cs)

Counted staffing group owned by one incident. It stores company/type name snapshots, a crew count, and one or more roster lead names.

It also stores a separate primary lead contact. The contact name is optional, but a phone number or email is required. Optional group-level milestones record dispatch, arrival on site, work start, work completion, and release.
