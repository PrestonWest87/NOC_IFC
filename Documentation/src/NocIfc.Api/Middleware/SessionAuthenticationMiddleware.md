# `NocIfc.Api/Middleware/SessionAuthenticationMiddleware.cs`

**Source:** [`src/NocIfc.Api/Middleware/SessionAuthenticationMiddleware.cs`](../../../../src/NocIfc.Api/Middleware/SessionAuthenticationMiddleware.cs)

## Route classification and restore gate

The middleware applies to paths beginning `/api/v1`; non-API paths continue unchanged. Public routes are exactly login, registration, registration validation, password-reset request/completion, recovery-email verification, and restore status. `GET /api/v1/system/branding` is an additional method-specific public read so the sign-in shell can load; `PUT` on that same path still requires an active session resolved by `IUserSessionResolver`.

Once the maintenance marker is active, all `/api/v1` requests except `/api/v1/restore-status`, health/readiness paths, and the staged-backup `.../restore` start path return HTTP 503 with structured `restore_in_progress` detail and `Retry-After: 5`. The active-restore marker also gates new requests if the coordinator resumes a persisted quiescing restore after restart. The restore-start exception allows the coordinator to create/resume the maintenance workflow. Non-OPTIONS API requests are counted for drain, excluding `/ready`, restore status, and restore-start. The counter is released in `finally`, including controller failure/cancellation.

## Token precedence and 401 behavior

Token resolution precedence is Bearer `Authorization`, then the `noc_backup_download` cookie for backup download paths. Query-string tokens are not accepted for `/api/v1` (they leak into access logs, history, and `Referer`); only `/ws` reads `?token=` in its own handler. Invalid/missing session returns HTTP 401 with `detail.code=unauthenticated`; valid users/tokens are stored in [`AuthenticatedUserContext`](../Authentication/AuthenticatedUserContext.md) before the next middleware/controller.

The middleware does not authorize page/action/site scope; MVC filters and feature commands do that. Public recovery endpoints deliberately receive no authenticated user context unless a separate controller dependency resolves identity. Header/query compatibility and restore gate behavior are part of the API contract; update both API docs and frontend clients when changing them.
