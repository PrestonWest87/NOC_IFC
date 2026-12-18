# `FiberIncidentStaffingRules.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentStaffingRules.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentStaffingRules.cs)

Shared staffing validation: crew counts are 1–500; each group needs 1–20 unique, trimmed lead names of at most 128 characters; required company/type labels are trimmed and bounded. Duplicate lead names are compared case-insensitively.
