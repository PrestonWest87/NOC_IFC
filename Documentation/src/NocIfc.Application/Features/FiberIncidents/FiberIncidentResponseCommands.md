# `FiberIncidentResponseCommands.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs)

Validates company/type names, incident-group lead contacts, crew counts and roster names, group IDs and milestone names, and additional route endpoints. Each group may have a blank primary lead name but must provide a valid phone or single email; contact values use `SiteContactRules`. Contact validation exceptions carry request field names (including initial-group indices) so the controller can return field-specific 422 details. Milestone timestamps are server-assigned; Released is terminal and does not require work completion. Confirmed invalid topology is rejected; an unverified SQL source raises a distinct unavailable result before store mutation. Group uniqueness, release state, and range ordering are rechecked transactionally by the store.
