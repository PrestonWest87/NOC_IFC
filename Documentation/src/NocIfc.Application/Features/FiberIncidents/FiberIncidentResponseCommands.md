# `FiberIncidentResponseCommands.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs)

Validates company/type names, reusable crew lead contacts, crew counts and incident lead names, group IDs and milestone names, and additional route endpoints. Crew-type lead names are optional; phone/email values use `SiteContactRules`, and at least one valid phone or email is required. Contact validation exceptions carry the affected request field names so the controller can return field-specific 422 details. Milestone timestamps are server-assigned; Released is terminal and does not require work completion. Confirmed invalid topology is rejected; an unverified SQL source raises a distinct unavailable result before store mutation. Group uniqueness, release state, and range ordering are rechecked transactionally by the store.
