# `AuditLogCommands`

**Source:** [`src/NocIfc.Application/Features/Identity/AuditLogCommands.cs`](../../../../../src/NocIfc.Application/Features/Identity/AuditLogCommands.cs)

Validates SPA page-view records before persistence: canonical page-to-route match, page grant, exact tab/page relationship, tab grant, restricted tabs (`PermissionCatalog.RestrictedTabPermission`, for example Operational Email templates needing `email.templates.manage`), and field bounds. The `/account` page is available to any authenticated user; display accounts cannot record the individual-only recovery tab. All other pages and restricted tabs are checked against the caller's live grants, with the normal administrator override. Invalid routes/tabs fail before writing; unauthorized views raise `AuditPermissionDeniedException` for a structured 403.
