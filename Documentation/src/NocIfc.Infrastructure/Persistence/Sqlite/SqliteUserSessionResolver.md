# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserSessionResolver.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserSessionResolver.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserSessionResolver.cs)

## Request-session resolution

Implements `IUserSessionResolver.ResolveAsync`. Blank tokens return `null`. A token matches an active user only when its `CapabilityTokenHash.Sha256` is present in `user_sessions` with `created_at` within `SessionLifetime` (24 hours from sign-in). The same query loads the user's role names, the union of their `role_permissions`, and the union of their `role_site_types` (through `user_roles`), so role and grant changes apply on the next request without an in-process cache.

If `last_activity_at` is missing/unparseable or at least five minutes old, the resolver writes current UTC activity time.

When the user holds `system.admin`, the resolver replaces their access with `PermissionCatalog.ExpandAdministrator` over the current site types from `SiteTypeQueries`. The projection also carries `account_type`. See [`EffectiveAccess`](../../../NocIfc.Domain/Identity/EffectiveAccess.md) and [`SessionAuthenticationMiddleware`](../../../NocIfc.Api/Middleware/SessionAuthenticationMiddleware.md).
