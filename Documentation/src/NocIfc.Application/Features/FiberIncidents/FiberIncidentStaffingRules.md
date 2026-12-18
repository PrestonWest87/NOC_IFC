# `FiberIncidentStaffingRules.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentStaffingRules.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentStaffingRules.cs)

Shared staffing validation: crew counts are 1–500; each group needs 1–20 unique, trimmed roster lead names of at most 128 characters and a valid phone number or single email address; the separate primary lead name is optional. Required company/type labels are trimmed and bounded. Duplicate roster names are compared case-insensitively.
