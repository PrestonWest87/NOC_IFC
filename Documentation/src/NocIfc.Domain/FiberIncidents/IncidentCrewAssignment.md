# `IncidentCrewAssignment.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentCrewAssignment.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentCrewAssignment.cs)

Incident-specific crew assignment and immutable identity snapshot with dispatch, on-site, work-start, and completion times. Application/SQLite rules preserve nondecreasing supplied milestones and prevent one incomplete identity assignment from appearing on multiple active incidents.
