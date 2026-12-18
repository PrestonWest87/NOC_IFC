# `NocIfc.Api/Controllers/LegacyAdminCompatibilityController.cs`

**Source:** [`src/NocIfc.Api/Controllers/LegacyAdminCompatibilityController.cs`](../../../../src/NocIfc.Api/Controllers/LegacyAdminCompatibilityController.cs)

## Purpose and access

This controller keeps older `/api/v1/admin/*` URLs alive for existing UI/API callers. Class-level `[RequireAction("admin.legacy-api")]` protects all operations, while custom role operations also call the application `RoleCommands` checks. It is a compatibility adapter, not the preferred endpoint home.

## Routes

- `GET /lists` combines RSS keyword/feed catalog with a deliberately compact user list (`id`, username, role, full name).
- `GET /roles`, `POST /roles`, `PUT /roles/{name}` read/create/update custom role definitions.
- `POST /users` creates an email-optional display account; absent role defaults to `viewer`.
- `POST /registration-invites` accepts legacy snake-case fields and a TTL override; absent TTL uses `REGISTRATION_INVITE_TTL_HOURS` or 72. It sends a one-time registration link after the response ([`DeferredEmail`](../Services/DeferredEmail.md)).
- `PUT /users/{username}/role` changes a role; `POST /users/{username}/reset-password` performs an administrator-assisted reset and session revocation.

Role and user admin failures preserve legacy detail strings except user command 403s, which return structured `permission_denied`. Invitation email uses saved public URL, environment fallback, then local default. The `LegacyRegistrationInviteRequest/Response` DTOs at the end of this file exist only for this wire contract; do not merge them with current typed invitation DTOs without parity review.
