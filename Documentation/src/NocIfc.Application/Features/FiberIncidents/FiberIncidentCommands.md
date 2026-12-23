# `FiberIncidentCommands.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentCommands.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentCommands.cs)

Validates incident creation at the API/application boundary, snapshots selected reference-directory circuits and optional initial counted groups (company/type labels, counts, the retained lead-name roster, and each group's primary lead contact), and calls the read-only network-source port. It also resolves and appends selected reference-directory circuit rows to an active incident as immutable snapshots. An unverified/unavailable source saves the incident and initial route as `PENDING`; confirmed invalid/disconnected/ambiguous results save nothing. A `READY` route must match requested endpoints, have unique ordered spans, and be connected end to end.
