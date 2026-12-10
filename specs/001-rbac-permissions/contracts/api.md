# Contract: API Changes

All other routes keep their paths; only their required permission changes from a legacy key to an ID (see [permission-ids.md](permission-ids.md)). Update `Documentation/API.md` and `Documentation/PERMISSIONS.md` together.

## Session user (login response, `GET /api/v1/auth/me`)

```jsonc
{
  "id": 7,
  "username": "jdoe",
  "roles": ["analyst", "email-sender"],         // replaces "role"
  "permissions": ["page.dashboards", "aiops.alerts.acknowledge", "..."], // replaces allowed_pages + allowed_actions
  "allowed_site_types": ["Substation", "Office"],
  "account_type": "individual"
}
```

Administrators receive every catalog ID (including `system.admin`) and every site type, as today.

## `GET /api/v1/permissions/catalog`

Same shape as `contracts/permission_catalog.json`; every entry now has `id` plus `key` (label), `description`, and `group` for actions.

## Roles

`POST /api/v1/user-admin/roles`, `PUT /api/v1/user-admin/roles/{name}` request (`GET .../role-definitions` returns the same shape):

```jsonc
{ "name": "email-sender", "permissions": ["page.operational-email", "email.operational.send"], "site_types": [] }
```

Response adds `"unknown_permissions": [...]` listing stored IDs not in the current catalog (edge case in the spec). Previously stored unknown IDs are preserved on update. Errors: 400 for newly added unknown IDs or site types; 403 for delegation violations; 409 `{"detail": "...", "code": "last_administrator"}` when the change would leave no active `system.admin` holder.

## Users

- User directory entries: `"role"` → `"roles": [..]`.
- `PUT /api/v1/user-admin/users/{username}/role` becomes `PUT /api/v1/user-admin/users/{username}/roles` with `{ "roles": ["analyst", "email-sender"] }`, replacing the user's assignments. Same 403 and 409 rules as above. Audited (FR-021).
- `PATCH /api/v1/user-admin/users/{username}/status` (deactivation) returns 409 `last_administrator` under the same rule.
- Invitations keep a single `role` (the initial assignment).

## Denied requests (existing shape, new values, one added field)

```jsonc
// 403
{ "detail": { "code": "permission_denied", "scope": "action",
  "permission": "email.operational.send",
  "label": "Action: Send Operational Email",            // added
  "message": "Missing permission: Action: Send Operational Email" } }
```

The `"role"` scope ("Administrator role required") is removed; former admin-only routes report their area permission instead.

401 behavior is unchanged.

## WebSocket `/ws`

Connect requires `page.aiops-rca` and `tab.aiops-rca.board`. `INVESTIGATING_UPDATE`/`RCA_UPDATE` require `aiops.tickets.dispatch`. Denials are logged (FR-022); the rejection message format is unchanged.
