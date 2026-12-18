# `IncidentCrewType.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentCrewType.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentCrewType.cs)

Reusable crew-type configuration owned by a company, with optional reusable lead name, phone, and email. The lead name may be blank; at least one validated phone number or single email address is required when the type is saved. Incident groups reference its stable ID and snapshot the company/type display names; incident-specific lead names and milestones remain on the group.
