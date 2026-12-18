# Research: Role-Based Access Control Rewrite

All Technical Context unknowns are resolved below. Each entry: Decision / Rationale / Alternatives considered.

## R1. Where the single decision path lives

- **Decision**: A pure `EffectiveAccess` value in `NocIfc.Domain.Identity` (permission set + site-type set + `Has(id)`, `HasAny(ids)`, `CanAccessSiteType(type)`, `IsAdministrator`). It is built once per request/message by the session resolver and carried on `AuthenticatedUser`. HTTP filter attributes, `AiopsWebSocketHub`, and application commands all call it. The existing `RequirePermissionAttribute` family stays as the HTTP adapter, collapsed to one `[RequirePermission("id", ...)]` (any-of) attribute plus `[RequirePage("page.id")]`.
- **Rationale**: `NocIfc.Application` references only `NocIfc.Domain`, so `IAuthorizationService` cannot reach application commands without breaking the documented layer direction (Constitution IV). The API uses its own session middleware, not an ASP.NET Core authentication scheme, so `[Authorize(Policy=...)]` would also need a custom scheme, a dynamic policy provider, and a result handler to keep today's structured 401/403 bodies. The existing filters already validate keys against the catalog at startup and emit those bodies. One pure evaluator meets FR-014 ("one shared decision path") with far less change.
- **Alternatives considered**: ASP.NET Core policy-based authorization (`IAuthorizationHandler`, resource handlers): rejected for the layering and middleware cost above; this deviates from the wording of the original rewrite note, but not from the spec. External policy engine: rejected in the spec.

## R2. Permission identifiers and catalog shape

- **Decision**: Add an `id` field to every entry in `contracts/permission_catalog.json`. The existing `key` stays as the display label (FR-001/FR-003). IDs are lowercase dot-separated: `page.<area>`, `tab.<page>.<tab>`, `<area>.<object>.<verb>`, plus `system.admin`. New entries (system.admin, Operational Email abilities, 10 area permissions) go in `actions` with a group. Full list: [contracts/permission-ids.md](contracts/permission-ids.md).
- **Rationale**: One canonical file (Constitution IV); labels can be renamed freely once nothing stores them.
- **Alternatives considered**: A second catalog file: rejected (two sources). Replacing `key` with `id`: rejected; every frontend label lookup would break at once.

## R3. Legacy-key mapping: where it lives and how it is frozen

- **Decision**: The legacy map is a frozen C# constant (`RbacLegacyPermissionMap`) in `Infrastructure/Persistence/EntityFramework`, used by both the conversion migration's SQL and the preflight check. It is not read from the catalog at migration time. A second frozen list, `RetiredLegacyKeys`, holds stored strings that grant nothing today (left over from earlier catalog renames); conversion drops them and logs a count. It starts empty and is filled from the operator-run production string inventory (tasks T053 step 0) before cutover.
- **Rationale**: Migrations must behave the same forever; reading the live catalog would change an old migration's result whenever the catalog changes. A test asserts every map target exists in the current catalog and every pre-change catalog key is mapped.
- **Alternatives considered**: `legacy` arrays inside the catalog: rejected for the freezing reason above.

## R4. Aborting the upgrade with a named reason (FR-020)

- **Decision**: `DatabaseMigrator.Migrate` runs a preflight before applying the RBAC migration when it is pending. It (a) lists distinct stored grant strings present in neither the frozen map nor `RetiredLegacyKeys` and (b) checks that at least one active user will hold `system.admin`, skipping (b) on a database with no users (fresh install; the seeder creates the admin). Any failure throws an exception that names the unmapped keys or the missing admin, and nothing is applied. The migration itself also runs inside EF's per-migration transaction.
- **Rationale**: SQLite migration SQL can't raise a readable error that names the bad values; C# preflight can. Both entry points (Compose `migrate` service and restore in `SqliteBackupManager`) already call `DatabaseMigrator.Migrate`, so one check covers both (FR-019).
- **Alternatives considered**: A SQL CHECK-constraint guard table: aborts, but the message can't name the keys.

## R5. Converting the legacy administrator name rule

- **Decision**: Roles named `admin` or `administrator` (case-insensitive) receive `system.admin`. Users whose `users.role` case-insensitively matches those names, but which has no exact `roles` row, are assigned to the seeded `admin` role. Users with an empty role are assigned to `analyst` (matching today's `COALESCE(NULLIF(u.role,''),'analyst')`). Users whose role name has no `roles` row (and isn't an admin name) get no assignment, matching today's effective "no grants".
- **Rationale**: Preserves today's exact effective access (SC-001), including the resolver's quirks.

## R6. Old columns and Down migration

- **Decision**: The migration drops `roles.allowed_pages`, `roles.allowed_actions`, `roles.allowed_site_types`, and `users.role` (FR-018a). `registration_invites.role` stays (an invite names one initial role, assigned when it is accepted). `Down()` throws `NotSupportedException`: the rollback path is the untouched original production file (Clarification 0).
- **Rationale**: One source of truth. A lossy reverse conversion would be code nobody runs.
- **Alternatives considered**: Reverse conversion in `Down()`: rejected as untested rollback code.

## R7. Site types storage

- **Decision**: A `role_site_types` table replaces the JSON list, in line with Clarification 1 (drop the old grant lists). Effective site types are the union across roles (Clarification 2). `system.admin` expands to every catalog permission and every current site type at resolve time, as today.

## R8. Shift Logbook "team" scoping with several roles

- **Decision**: Shift-log entries keep storing an author role name. A non-administrator reads entries authored under any of their role names. When creating an entry, the requested role is used if the user holds it, otherwise their first role by name. Summary generation filters by the same set.
- **Rationale**: Today this uses the single `user.Role`. This is the smallest change that keeps team separation with multiple roles.

## R9. Change propagation (FR-008)

- **Decision**: No caching. `SqliteUserSessionResolver` already resolves the user on every HTTP request and the WebSocket hub revalidates sessions; the new joins (`user_roles` → `role_permissions`, `role_site_types`) run in the same query.
- **Rationale**: Changes apply on the next request at no extra cost; the user base is small.

## R10. Last-administrator floor (FR-006)

- **Decision**: Role updates, user role-assignment changes, and user deactivation run a "count active users holding system.admin after this change" check inside the same store transaction and reject with a 409-style validation error when it would reach zero. Roles cannot be deleted today, so no delete path is added.

## R11. Denial logging (FR-022)

- **Decision**: The HTTP filter adapter and the WebSocket hub log each denial at Warning with user ID, username, permission ID, and route or message type. The audit table is not used.

## R12. Verifying equivalence (SC-001)

(The equivalence test also runs on a Python-era database adopted at Alembic `20261125_0025` and migrated through the full chain, because that is the production cutover path; Constitution, Development Workflow.)


- **Decision**: A migration test builds a pre-migration database with built-in, custom, admin-named, empty-role, and orphan-role users. It computes each user's legacy effective grants with the old algorithm and maps them through the frozen map, migrates, then asserts the new effective permission set equals the mapped set for every user. Quickstart repeats a before/after SQL snapshot on a copy of `data-dev`.

## R13. Write endpoints guarded only by a page grant (FR-010)

- **Decision**: Before the catalog is finalized, inventory every state-changing route (attribute and inline checks) whose only guard is a page grant. Each gets an ability ID that is added to the catalog and the frozen map, and the map grants it to roles holding that page, so no access is lost (FR-017). Inventory result (T003, 2026-12-10): the only state-changing routes guarded solely by a page grant are in `OperationalEmailController` (class-level `[RequirePage("Operational Email")]`):
  - `POST /operational-email/send` → `email.operational.send`
  - `POST /operational-email/schedule` → `email.operational.schedule`
  - `DELETE /operational-email/scheduled/{emailId}` → `email.operational.schedule`

  All other write routes without an action attribute are either class-level `[RequireAdministrator]` (covered by the area permissions) or personal/public account routes (authentication, profile, recovery email, audit page-access records, restore status), which need no grant. Inline-checked commands (Shift Logbook, Resources, Facilities, Application Settings) already require an action grant.
- **Rationale**: New abilities found after the conversion migration would need a second data migration.
