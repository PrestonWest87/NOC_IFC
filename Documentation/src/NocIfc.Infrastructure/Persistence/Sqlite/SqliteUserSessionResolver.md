# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserSessionResolver.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserSessionResolver.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserSessionResolver.cs)

## Request-session resolution

Implements `IUserSessionResolver.ResolveAsync`. Blank tokens return `null`. A token matches an active user only when its `CapabilityTokenHash.Sha256` is present in `user_sessions` with `created_at` within `SessionLifetime` (24 hours from sign-in). The legacy `users.session_token` column is no longer accepted. The query loads the current role's pages/actions/site types at request time, so administrator changes take effect without an in-process permission cache.

If `last_activity_at` is missing/unparseable or at least five minutes old, the resolver writes current UTC activity time. The refresh is intentionally throttled by the persisted timestamp to avoid a write on every API request.

Administrator recognition is derived from `AuthenticatedUser.IsAdministrator`. For built-in administrator role names, the resolver replaces stored grants with the canonical page/action sets and current site types from `SiteTypeQueries`; this is the intentional role override. Other users receive the joined role grants as stored.

The session projection also carries `account_type` so application use cases can validate individual-only Account settings tabs. The token remains opaque at this boundary; HTTP bearer/query extraction and revalidation policy live in API middleware and WebSocket handlers. See [`SessionAuthenticationMiddleware`](../../../NocIfc.Api/Middleware/SessionAuthenticationMiddleware.md) and [`AuthenticatedUser`](../../../NocIfc.Domain/Identity/AuthenticatedUser.md).
