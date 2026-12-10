# Data Model: Role-Based Access Control Rewrite

## Schema changes (one EF Core migration, `ConvertToRoleBasedAccess`)

### New tables

**`role_permissions`**

| Column | Type | Rules |
|---|---|---|
| `role_id` | INTEGER | NOT NULL, FK → `roles.id` ON DELETE CASCADE |
| `permission_id` | VARCHAR(128) | NOT NULL; must be a catalog ID when written by the API |

PK (`role_id`, `permission_id`). Index on `permission_id` (for "who holds system.admin").

**`role_site_types`**

| Column | Type | Rules |
|---|---|---|
| `role_id` | INTEGER | NOT NULL, FK → `roles.id` ON DELETE CASCADE |
| `site_type` | VARCHAR | NOT NULL |

PK (`role_id`, `site_type`).

**`user_roles`**

| Column | Type | Rules |
|---|---|---|
| `user_id` | INTEGER | NOT NULL, FK → `users.id` ON DELETE CASCADE |
| `role_id` | INTEGER | NOT NULL, FK → `roles.id` ON DELETE RESTRICT |

PK (`user_id`, `role_id`). Index on `role_id`.

### Dropped columns

- `roles.allowed_pages`, `roles.allowed_actions`, `roles.allowed_site_types`
- `users.role`

### Unchanged

- `roles.id`, `roles.name` (unique). The name has no meaning to authorization.
- `registration_invites.role`: the initial role; on acceptance it becomes one `user_roles` row.
- Shift-log entries keep their stored author role name (see research R8).

## Conversion (inside the migration, after preflight)

1. Create the three tables.
2. `role_permissions` ← for each role, `json_each(allowed_pages)` ∪ `json_each(allowed_actions)` joined to the frozen legacy map (one legacy key → one or more IDs). Invalid or non-array JSON contributes nothing, matching today's reader.
3. `role_permissions` ← `system.admin` for roles whose name is `admin`/`administrator` (case-insensitive).
4. `role_site_types` ← `json_each(allowed_site_types)`, distinct.
5. `user_roles` ← for each user:
   - `role` empty/NULL → `analyst` role (if present);
   - exact `roles.name` match → that role;
   - else case-insensitive `admin`/`administrator` → seeded `admin` role;
   - else no row.
6. Drop the old columns (EF SQLite table rebuild).

Preflight (C#, before step 1; see research R4) aborts if any stored grant string is unmapped, or if a database with users would end with no active `system.admin` holder.

## Domain types

- **`EffectiveAccess`** (Domain, immutable): `IReadOnlySet<string> Permissions`, `IReadOnlySet<string> SiteTypes`; `Has(id)`, `HasAny(params ids)`, `CanAccessSiteType(type)`, `IsAdministrator => Has("system.admin")`. Administrator expansion (all catalog IDs and all site types) happens before construction.
- **`AuthenticatedUser`**: replaces `Role`, `AllowedPages`, `AllowedActions`, `AllowedSiteTypes` with `IReadOnlyList<string> Roles` and `EffectiveAccess Access`. `IsAdministrator` delegates to `Access`.
- **`RoleDefinition`**: `Id`, `Name`, `IReadOnlyList<string> Permissions`, `IReadOnlyList<string> SiteTypes`.

## Validation rules

- Role writes: every newly added permission must be a catalog ID (see unknown IDs below); site types must be in the live site-type catalog (existing rule; legacy site types already on the role may be kept).
- Delegation (FR-009, unchanged semantics): a non-administrator editor can only grant IDs and site types they hold. They cannot grant `system.admin`, cannot edit a role holding `system.admin`, and cannot assign a role holding an elevated identity permission (`identity.users.manage`, `identity.roles.manage`, `identity.recovery.review`, `identity.recovery-email.approve`).
- Last-administrator floor (FR-006): reject any role update, assignment change, or deactivation that leaves zero active users holding `system.admin`.
- Unknown stored IDs (for example from a newer backup) are ignored by `EffectiveAccess`, kept in storage, and reported in the role editor. On role update, unknown IDs the role already holds are preserved untouched; only newly added IDs must exist in the catalog.

## State transitions

- A user's roles change → effective access changes on the next request or WebSocket revalidation (no sign-out).
- A user with zero roles → can sign in and reach `/account` only.
