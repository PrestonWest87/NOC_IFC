# Implementation Plan: Role-Based Access Control Rewrite

**Branch**: `dev-perms` (Spec Kit feature dir `001-rbac-permissions`) | **Date**: 2026-12-10 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/001-rbac-permissions/spec.md`

## Summary

Replace the single-role, name-based admin model with role-based access control: stable permission IDs in the existing catalog, multiple roles per user, `system.admin` as a permission, ten grantable admin-area permissions, and Operational Email split into view/send/schedule/templates. One EF Core migration converts existing roles through a frozen legacy map (with a C# preflight that aborts on unmapped keys or a missing administrator) and drops the old JSON grant columns and `users.role`. Every decision goes through one pure `EffectiveAccess` evaluator built by the session resolver and used by the HTTP filter attributes, the WebSocket hub, and application commands ([research R1](research.md#r1-where-the-single-decision-path-lives)).

## Technical Context

**Language/Version**: .NET 10 / C#; TypeScript / React (Vite) frontend

**Primary Dependencies**: ASP.NET Core MVC, EF Core (SQLite provider), Microsoft.Data.Sqlite, React. No new dependencies.

**Storage**: SQLite; EF Core migrations own the schema. The new migration follows `20261208190148_AddUserFavorites`.

**Testing**: `dotnet test NocIfc.sln` (`qa/NocIfc.Application.Tests`, `qa/NocIfc.Api.Tests`); `npm run build` in `web/`

**Target Platform**: Linux containers via Docker Compose (`noc-ifc-dev`, `./data-dev`)

**Project Type**: C# modular monolith + React SPA

**Performance Goals**: No new target. Effective access is resolved per request in the existing session query (three small joins).

**Constraints**: Immutable Alembic baseline; forward-only migration (`Down()` not supported; rollback is the untouched production file); `dev`/`dev-c` data isolation; Domain → Application → Infrastructure → host layering; the frozen legacy map must not read the live catalog.

**Scale/Scope**: Tens of users, under 20 roles, about 75 permission IDs. Touches ~260 enforcement call sites (173 `RequireAction`, 22 `RequirePage`, 15 `RequireAny*`, 34 `RequireAdministrator`, 47 `IsAdministrator` uses, inline checks) and 79 frontend permission-string references.

## Constitution Check

*GATE: passed before Phase 0; re-checked after Phase 1.*

| Principle | How the plan complies | Status |
|---|---|---|
| I. Operational Integrity | The preflight aborts before any change; conversion runs in EF's migration transaction; backup is taken before cutover; the equivalence test proves no access change; the last-admin floor is enforced at runtime | Pass |
| II. Authorization at Every Boundary | Every HTTP route, WebSocket command and scoped command uses `EffectiveAccess`; catalog IDs are validated at startup; least privilege: new area permissions go to nobody except via `system.admin`; denials logged | Pass |
| IV. Explicit Contracts | `contracts/permission_catalog.json` stays canonical (gains `id`); API changes in [contracts/api.md](contracts/api.md); `Documentation/PERMISSIONS.md`, `API.md`, `DATABASE_SCHEMA.md`, `MIGRATION_COMPATIBILITY.md`, `FRONTEND.md` updated together; layering kept (no ASP.NET types in Application) | Pass |
| V. Verifiable Changes | Migration-equivalence, preflight, policy, WebSocket, and last-admin tests; fresh database, upgrade, and pre-upgrade restore checks per [quickstart.md](quickstart.md) | Pass |
| Constraints: forward migrations | `Down()` throws by design. Rollback is the untouched original database, consistent with the user's cutover plan (Clarification 0) | Pass (documented in `MIGRATION_COMPATIBILITY.md`) |

Post-design re-check: no new violations. Complexity Tracking is not needed.

## Project Structure

### Documentation (this feature)

```text
specs/001-rbac-permissions/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   ├── permission-ids.md     # IDs + frozen legacy map
│   └── api.md                # session, catalog, role, user, 403 changes
└── tasks.md                  # /speckit-tasks
```

### Source Code (affected paths)

```text
contracts/permission_catalog.json                         # + id on every entry, new abilities
src/NocIfc.Domain/Identity/
├── EffectiveAccess.cs                                    # new: the single decision path
├── AuthenticatedUser.cs                                  # Roles + Access replace Role/Allowed*
└── RoleDefinition.cs                                     # Permissions + SiteTypes
src/NocIfc.Application/Features/Identity/
├── PermissionCatalog.cs                                  # id lookups, labels, all IDs
├── RoleAccessPolicy.cs                                   # name check removed; elevated IDs
├── RoleCommands.cs, UserAdminCommands.cs                 # IDs, multi-role, last-admin floor
└── AuditLogCommands.cs, RecoveryReviewerQueries.cs, …    # inline checks → Access
src/NocIfc.Application/Features/{Logbook,Resources,Settings,AIOps,…}/  # inline checks → Access (R8 for logbook)
src/NocIfc.Infrastructure/Persistence/
├── EntityFramework/NocIfcDbContext.cs, DatabaseSeeder.cs, DatabaseMigrator.cs (+ preflight)
├── EntityFramework/RbacLegacyPermissionMap.cs            # new: frozen map
├── EntityFramework/Migrations/<ts>_ConvertToRoleBasedAccess.cs
└── Sqlite/SqliteUserSessionResolver.cs, SqliteRoleDirectory.cs, SqliteUserDirectory.cs,
    SqliteUserAdminStore.cs, SqliteAuthenticationStore.cs
src/NocIfc.Api/
├── Authorization/PermissionFilters.cs                    # RequirePermission/RequirePage on IDs; denial logging
├── Controllers/**                                        # attribute values → IDs; RequireAdministrator → area IDs
├── Contracts/LoginResponse.cs, RoleResponse.cs, RoleDefinitionRequest.cs, UserDirectoryResponse.cs
└── Services/AiopsWebSocketHub.cs
web/src/utils/{permissions.ts,pageTabs.ts,AuthContext.ts}, web/src/pages/admin/{UsersSection,RoleEditor}.tsx, pages using action strings
qa/NocIfc.Application.Tests/, qa/NocIfc.Api.Tests/        # new and updated tests (qa/ is tracked; only tests/ is local-only)
Documentation/{PERMISSIONS,API,DATABASE_SCHEMA,MIGRATION_COMPATIBILITY,FRONTEND,USER_GUIDE}.md
```

**Structure Decision**: Existing projects only. No new project, package, or abstraction layer; one new Domain type (`EffectiveAccess`) and one frozen-map class.

## Phasing (input to /speckit-tasks)

1. **Catalog + Domain**: add IDs to the catalog; `EffectiveAccess`; `PermissionCatalog` ID APIs; catalog/map tests.
2. **Schema + conversion**: EF entities, frozen map, preflight, migration, seeder (fresh DB seeds IDs and assignments); equivalence, preflight, and fresh-database tests.
3. **Resolver + identity commands**: session resolver joins; roles and multi-role assignment; delegation on IDs; last-admin floor; audit; API contracts.
4. **Enforcement sweep**: filter attributes on IDs with denial logging; replace `RequireAdministrator` with area IDs; Operational Email split; inline `IsAdministrator`/`AllowedActions` checks → `Access`; WebSocket hub; logbook multi-role (R8).
5. **Frontend**: session `permissions`/`roles`; ID-based checks; role editor (IDs, labels, unknown IDs); multi-role user editor.
6. **Docs + verification**: canonical docs; full quickstart run including pre-upgrade restore and a production-copy rehearsal.

Phases 2–5 land together on `dev-perms` before merging. The database changes shape in phase 2, so intermediate phases need not be deployable on their own.

## Complexity Tracking

Not needed: no constitution violations.
