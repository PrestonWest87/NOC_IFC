---

description: "Task list for the Role-Based Access Control rewrite"
---

# Tasks: Role-Based Access Control Rewrite

**Input**: Design documents from `/specs/001-rbac-permissions/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/permission-ids.md, contracts/api.md, quickstart.md

**Verification**: Required by Constitution V (authorization and persistence changes). Tests go in the tracked `qa/NocIfc.Application.Tests/` and `qa/NocIfc.Api.Tests/` projects; never stage anything under the local-only `tests/` directory.

**Organization**: By user story. The migration drops the legacy columns, so **US1 is the indivisible MVP**: it converts storage and re-points every check to permission IDs with unchanged behavior. US2–US5 then add the new capabilities on top. Admin-only routes temporarily require `system.admin` in US1; US2 splits them into area permissions.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependency on incomplete tasks)
- **[Story]**: US1–US5 from spec.md

---

## Phase 1: Setup

**Purpose**: Freeze the baseline before any change.

- [X] T001 Run `dotnet test NocIfc.sln` and `npm run build` in `web/` on `dev-perms`; record pass counts in `specs/001-rbac-permissions/quickstart.md` under a new "Baseline" note (baseline: 88 Api + 362 Application tests pass; web build passes)
- [X] T002 Create a disposable copy `/tmp/rbac-check/noc_fusion.db` from `data-dev/noc_fusion.db` and capture `/tmp/rbac-before.txt` with the "Before" query in quickstart.md step 2 (used again in T033)

---

## Phase 2: Foundational (blocks all stories)

**Purpose**: Additive building blocks. Nothing here changes runtime behavior.

- [X] T003 Inventory every state-changing route in `src/NocIfc.Api/Controllers/**` and the application commands they call whose only guard is a page grant (attribute or inline); record each route with its new ability ID in `specs/001-rbac-permissions/research.md` R13 and add the IDs to `contracts/permission-ids.md` (granted to roles holding that page)
- [X] T004 Add an `id` to every page, tab, and action entry in `contracts/permission_catalog.json`, and add the 13 new ability entries (with `group` and `description`), exactly as listed in `specs/001-rbac-permissions/contracts/permission-ids.md`; keep every existing `key` as the label plus every ability recorded in research.md R13
- [X] T005 [P] Create `src/NocIfc.Domain/Identity/EffectiveAccess.cs`: an immutable record holding `Permissions` and `SiteTypes` sets, with `Has`, `HasAny`, `CanAccessSiteType` and `IsAdministrator => Has("system.admin")` (data-model.md "Domain types → EffectiveAccess")
- [X] T006 Extend `src/NocIfc.Application/Features/Identity/PermissionCatalog.cs` with ID APIs: `AllIds`, `PageIds`, `ContainsId`, `LabelFor(id)`, `KindFor(id)`, `TabIdFor(page, tabValue)`, and `IsKnownId`, all read from the embedded catalog. Keep the old key APIs until T028 removes them
- [X] T007 [P] Create `src/NocIfc.Infrastructure/Persistence/EntityFramework/RbacLegacyPermissionMap.cs` with the frozen `IReadOnlyList<(string LegacyKey, string PermissionId)>` from contracts/permission-ids.md, including the split rows (`Operational Email` → page + send + schedule) and `Resource Management` → `page.resources`. Add a `ToSqlValues()` helper that renders a SQL `VALUES` list, escaping single quotes plus the R13 page→ability rows, and an empty frozen `RetiredLegacyKeys` list with a comment that it is filled from the operator's production string inventory (research R3)
- [X] T008 [P] Add catalog/map tests in `qa/NocIfc.Api.Tests/PermissionCatalogTests.cs`: IDs are unique and lowercase-dotted; every map target `ContainsId`; every pre-change label (pages, tabs, actions) appears as a map source; the 13 new IDs exist
- [X] T009 [P] Add `EffectiveAccess` unit tests in `qa/NocIfc.Application.Tests/EffectiveAccessTests.cs`: membership, any-of, site types, unknown IDs ignored, administrator flag

**Checkpoint**: The catalog has IDs, the evaluator exists, and the frozen map is tested.

---

## Phase 3: User Story 1 — Upgrade without losing or gaining access (P1) 🎯 MVP

**Goal**: Convert storage and switch every check to IDs; each user's allowed operations stay identical.

**Independent Test**: The quickstart step 2 before/after comparison on a `data-dev` copy matches, and `MigrationEquivalenceTests` passes.

### Verification (write first; they must fail before implementation)

- [X] T010 [P] [US1] Migration-equivalence test in `qa/NocIfc.Application.Tests/RbacMigrationEquivalenceTests.cs`. Build a pre-migration database at `AddUserFavorites` with built-in roles, a custom role, an `Admin`-cased user without a matching role row, an empty-role user, an orphan-role user, a role holding `Operational Email`, and a role holding `Resource Management`. Compute legacy effective grants using the old resolver rules mapped through `RbacLegacyPermissionMap`, migrate, then assert set equality per user (research R5, R12)
- [X] T011 [P] [US1] Preflight tests in `qa/NocIfc.Application.Tests/RbacMigrationPreflightTests.cs`: an unmapped stored key aborts with a message naming it; a string on `RetiredLegacyKeys` is dropped without aborting; users present but no admin-named assignment aborts; a fresh database with no users passes. Assert the database is byte-identical after each abort (FR-020)
- [X] T012 [P] [US1] Restore conversion test in `qa/NocIfc.Application.Tests/SqliteBackupManagerTests.cs`: restoring a pre-migration package yields converted `role_permissions`/`user_roles` (FR-019)
- [X] T013 [P] [US1] Fresh-database seeding test in `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs`. On an empty database, migrate and seed: `admin` holds `system.admin`, `analyst`/`viewer`/`user-admin` hold the ID equivalents of their current seeds, and the bootstrap admin user has a `user_roles` row. A second seed run changes nothing
- [X] T014 [P] [US1] Adoption-path equivalence test in `qa/NocIfc.Application.Tests/RbacMigrationEquivalenceTests.cs`: create a Python-era database at Alembic `20261125_0025` (as the existing adoption tests in `EntityFrameworkMigrationTests.cs` do) with Python-era roles, an admin-named user, and an `Operational Email` role; run the full `DatabaseMigrator.Migrate` (adopt → all migrations → conversion) and assert per-user equivalence as in T010 (Constitution: adoption path; research R12)

### Schema and conversion

- [X] T015 [P] [US1] Add EF entities `RolePermission`, `RoleSiteType`, `UserRole` in `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/`. Remove `AllowedPages`/`AllowedActions`/`AllowedSiteTypes` from `Entities/Role.cs` and `Role` from the `User` entity. Map them in `NocIfcDbContext.cs` (data-model.md: `role_permissions.role_id`, `role_permissions.permission_id`, `role_site_types.role_id`, `role_site_types.site_type`, `user_roles.user_id`, `user_roles.role_id`, with their keys, FKs and indexes)
- [X] T016 [US1] Add the migration preflight to `src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.cs`. When `ConvertToRoleBasedAccess` is pending, read distinct `json_each` values from `roles.allowed_pages`/`allowed_actions`, drop and count strings in `RetiredLegacyKeys`, compare the rest with `RbacLegacyPermissionMap`, and check the admin rule from research R5. If either fails, throw `InvalidOperationException` naming the strings in neither list or the missing admin (research R4)
- [X] T017 [US1] Generate `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/<timestamp>_ConvertToRoleBasedAccess.cs` with `dotnet ef migrations add`, then hand-write `Up()` conversion SQL in data-model.md "Conversion" order (steps 1–6) using `RbacLegacyPermissionMap.ToSqlValues()`. `Down()` throws `NotSupportedException` with a comment pointing to the untouched-original rollback (research R6). Confirm the model snapshot drops the four columns
- [X] T018 [US1] Update `src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs`. Seed roles through `role_permissions`/`role_site_types` using IDs (`admin` = `system.admin` plus site types; analyst/viewer/user-admin = ID equivalents of today's lists). Assign the bootstrap admin through `user_roles`. Keep it idempotent on already-converted databases, since it runs on every stack start

### Resolver, domain, identity

- [X] T019 [US1] Change `src/NocIfc.Domain/Identity/AuthenticatedUser.cs` to `Roles` + `EffectiveAccess Access` with `IsAdministrator => Access.IsAdministrator`. Change `RoleDefinition.cs` to `Permissions` + `SiteTypes`, and `LoginUser.cs` to match (data-model.md "Domain types")
- [X] T020 [US1] Rewrite `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserSessionResolver.cs` to load roles, permissions, and site types through `user_roles` → `role_permissions`/`role_site_types`. Expand `system.admin` to `PermissionCatalog.AllIds` plus all site types (research R7, R9). Update `qa/NocIfc.Api.Tests/SqliteUserSessionResolverTests.cs`
- [X] T021 [P] [US1] Update `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAuthenticationStore.cs`, `SqliteRoleDirectory.cs`, `SqliteUserDirectory.cs`, `SqliteUserAdminStore.cs` (and invitation acceptance, which inserts a `user_roles` row from `registration_invites.role`) to the new tables. Update their `qa/NocIfc.Application.Tests/Sqlite*Tests.cs`
- [X] T022 [US1] Update `src/NocIfc.Application/Features/Identity/RoleCommands.cs`, `RoleQueries.cs`, `RoleAccessPolicy.cs`. Validate newly added IDs against the catalog while preserving unknown IDs the role already holds (data-model.md "Validation rules"); express the delegation rules with `system.admin` and the four elevated identity IDs (data-model.md "Validation rules"); delete the name-based `IsAdministratorRole`. Add the last-administrator floor to role update (FR-006, research R10). Update `qa/NocIfc.Application.Tests/RoleCommandsTests.cs`/`RoleQueriesTests.cs`
- [X] T023 [US1] Update `src/NocIfc.Application/Features/Identity/UserAdminCommands.cs`, `AuthenticationService.cs`, `RecoveryReviewerQueries.cs`, `AuditLogCommands.cs` to use `Access`/IDs. Add the last-administrator floor to deactivation and to the existing `PUT users/{username}/role` endpoint (which writes a single `user_roles` row until T040 replaces it), and audit role changes with the added/removed IDs (FR-021). Update the matching tests

### Enforcement sweep (same behavior, IDs)

- [X] T024 [US1] Rework `src/NocIfc.Api/Authorization/PermissionFilters.cs` into `[RequirePage("page.*")]` and `[RequirePermission(params ids)]` (any-of), validated with `PermissionCatalog.ContainsId` at construction. Remove `RequireAction`/`RequireAnyAction`/`RequireAnyPage`. Make `RequireAdministrator` require `system.admin`. Add `label` to the 403 body (contracts/api.md). Update `qa/NocIfc.Api.Tests/PermissionFilterTests.cs`
- [X] T025 [P] [US1] Replace attribute arguments with IDs in `src/NocIfc.Api/Controllers/`: `DashboardController.cs`, `ThreatController.cs`, `ThreatHuntingController.cs`, `KeywordAnalysisController.cs`, `Regional/RegionalController.cs`, `ReportingController.cs`, `EmailController.cs`
- [X] T026 [P] [US1] Replace attribute arguments and inline checks with IDs/`Access` in `src/NocIfc.Api/Controllers/AIOps/AiopsRcaReadController.cs`, `AIOps/AiopsRcaDangerController.cs`, `Logbook/ShiftLogbookController.cs`, `ResourcesController.cs`, `ApplicationSettingsController.cs`, `AuditLogController.cs`, `AccountRecoveryController.cs`, `RecoveryEmailController.cs`, `RecoveryEmailAdminController.cs`, `UserAdminController.cs`, `UserInvitationsController.cs`, `LegacySettingsCompatibilityController.cs`, `OperationalEmailController.cs`, `SettingsReferenceDirectoriesController.cs`, `FacilitiesController.cs`, `AiSmtpSettingsController.cs`, `LlmController.cs` (done keeping the existing attribute names `RequirePage`/`RequireAction`/`RequireAny*` on IDs instead of renaming ~200 call sites; behavior identical)
- [X] T027 [P] [US1] Replace inline `AllowedActions`/`AllowedSiteTypes`/`IsAdministrator` uses with `user.Access` in `src/NocIfc.Application/Features/AIOps/{AiopsDashboardQueries,AiopsRcaAnalysisQueries,AiopsSitrepActionCommands,AiopsTicketCommands}.cs`, `Dashboard/DashboardQueries.cs`, `Resources/ResourceCommands.cs`, `Settings/{ApplicationSettingsCommands,FacilityDirectoryCommands}.cs`, `src/NocIfc.Api/Services/AiopsWebSocketHub.cs`, `src/NocIfc.Api/Contracts/AiopsDashboardContracts.cs`
- [X] T028 [US1] Remove the legacy key APIs from `PermissionCatalog.cs` (`PageKeys`, `AdministratorActionKeys`, `ContainsPage`, `ContainsGrant`, `IsAdministratorOnlyTab` string forms); fix remaining compile errors; `dotnet build NocIfc.sln` clean

### API contracts and frontend

- [X] T029 [US1] Update `src/NocIfc.Api/Contracts/LoginResponse.cs` (`roles`, `permissions`, `allowed_site_types`), `RoleResponse.cs` and `RoleDefinitionRequest.cs` (`permissions`, `site_types`, `unknown_permissions`), and `UserDirectoryResponse.cs` (`roles`), per contracts/api.md. Update `qa/NocIfc.Api.Tests/UserAdminControllerTests.cs`
- [X] T030 [US1] Switch `web/src/utils/permissions.ts`, `pageTabs.ts` (`TAB_PERMISSION_MAP`), `routeConfig.ts`, and `AuthContext.ts` to `user.permissions` and IDs; `isAdministrator` = `permissions.includes("system.admin")`
- [X] T031 [P] [US1] Replace permission strings with IDs in `web/src/components/{Layout,SystemMarquee}.tsx`, `web/src/hooks/useAIOpsWebSocket.ts`, and `web/src/pages/{AccountSettingsPage,AdminPage,AiopsRcaPage,DashboardPage,KeywordAnalysisPage,OperationalEmailPage,RegionalGridPage,ReportingPage,ShiftLogbookPage,ThreatHuntingPage,ThreatTelemetryPage}.tsx`, `web/src/pages/resources/resources.ts`, `web/src/pages/shift-logbook/{ActiveShiftTab,EntryList}.tsx`, `web/src/pages/admin/ApplicationSection.tsx`
- [X] T032 [US1] Update `web/src/pages/admin/RoleEditor.tsx` to edit `permissions` by ID, showing catalog labels/groups and any `unknown_permissions`. Update `web/src/pages/admin/UsersSection.tsx` to display `roles`; `npm run build` passes
- [X] T033 [US1] Run quickstart.md step 2 on `/tmp/rbac-check/noc_fusion.db` and compare with `/tmp/rbac-before.txt`; run step 3 (pre-upgrade restore) against the dev project; record results in quickstart.md (done 2026-12-10: data-dev copy converted, admin keeps `system.admin`; pre-upgrade restore covered by `SqliteBackupManagerTests` Alembic case rather than a Compose restore, to avoid migrating the shared `data-dev`)

**Checkpoint**: Storage is converted, every check uses IDs, and access is identical. This is shippable on its own.

---

## Phase 4: User Story 2 — Delegate administrative tasks without full admin (P1)

**Goal**: The ten area permissions replace `system.admin` on former admin-only routes.

**Independent Test**: A role with only `settings.email-contacts.manage` (plus `page.admin` and `tab.admin.email-contacts`) can replace contacts and gets a 403 naming `backup.manage` on backups.

### Verification

- [X] T034 [P] [US2] Area-permission tests in `qa/NocIfc.Api.Tests/AdminAreaPermissionTests.cs`: for each of the ten areas, the holder is allowed on that area's routes and denied on another area's route, and the 403 names the expected ID (SC-002)

### Implementation

- [X] T035 [P] [US2] Replace `[RequireAdministrator]` with area IDs in `SettingsReferenceDirectoriesController.cs` (`settings.email-contacts.manage`, `settings.network-orders.manage`), `FacilitiesController.cs` (`settings.facilities.manage`), `AssetInventoryController.cs` (`settings.assets.manage`), `AiSmtpSettingsController.cs` and `LlmController.cs` (`settings.ai-smtp.manage`) under `src/NocIfc.Api/Controllers/`
- [X] T036 [P] [US2] Replace `[RequireAdministrator]` with area IDs in `BackupRestoreController.cs` (`backup.manage`), `DangerZoneController.cs` (`danger-zone.execute`), `LegacyAdminCompatibilityController.cs` (`admin.legacy-api`), `ResourcesController.cs` home-base route (`resources.home-base.manage`), and `OperationalEmailController.cs` template-default/signature routes (`email.templates.manage`)
- [X] T037 [US2] Replace admin-only inline checks with area IDs in `src/NocIfc.Application/Features/Resources/ResourceCommands.cs` and `Settings/FacilityDirectoryCommands.cs`, and replace `PermissionCatalog.IsAdministratorOnlyTab` with the matching area IDs (`resources.home-base.manage`, `email.templates.manage`). Then delete `RequireAdministrator` from `PermissionFilters.cs` once no controller uses it (SC-003)
- [X] T038 [P] [US2] Gate the matching UI controls on area IDs instead of `isAdministrator` in `web/src/pages/AdminPage.tsx`, `web/src/pages/OperationalEmailPage.tsx`, `web/src/pages/resources/resources.ts`, and the Settings sections under `web/src/pages/admin/`

**Checkpoint**: Every former admin-only operation can be delegated area by area.

---

## Phase 5: User Story 3 — Assign several roles to one user (P2)

**Goal**: Multi-role assignment through the API and UI.

**Independent Test**: A user with `analyst` + `email-sender` can do the union of both roles; removing one takes effect on the next request without signing in again.

### Verification

- [X] T039 [P] [US3] Tests in `qa/NocIfc.Application.Tests/UserAdminCommandsTests.cs` and `qa/NocIfc.Api.Tests/UserAdminControllerTests.cs`: assigning and replacing roles; union of access; immediate effect on the next resolve; delegation 403; 409 `last_administrator` when the last `system.admin` holder loses the role; an audit entry lists the changes; a user with zero roles signs in, `/auth/me` returns empty `permissions`, protected routes return 403, and `/account` works (first confirm `web/src/components/Layout.tsx` first-allowed-page logic sends that user to `/account`)

### Implementation

- [X] T040 [US3] Replace `PUT users/{username}/role` with `PUT users/{username}/roles` in `src/NocIfc.Api/Controllers/UserAdminController.cs` and a `ReplaceRolesAsync` command in `src/NocIfc.Application/Features/Identity/UserAdminCommands.cs`, plus `SqliteUserAdminStore.cs`. Each assigned role must pass delegation; apply the last-admin floor inside the store transaction (data-model.md `user_roles.user_id`, `user_roles.role_id`; contracts/api.md "Users")
- [X] T041 [US3] Shift Logbook multi-role scoping per research R8 in `src/NocIfc.Application/Features/Logbook/ShiftLogbookCommands.cs` (read, create, summary) and `web/src/pages/shift-logbook/ActiveShiftTab.tsx` (role picker limited to the user's roles); update `qa/NocIfc.Application.Tests/ShiftLogbookCommandsTests.cs`
- [X] T042 [US3] Multi-select role editor for users in `web/src/pages/admin/UsersSection.tsx`, using the existing `web/src/components/SearchableMultiSelect.tsx`

**Checkpoint**: Combined access without cloning roles.

---

## Phase 6: User Story 4 — Separate opening a page from acting on it (P2)

**Goal**: Operational Email view, send, and schedule are enforced separately.

**Independent Test**: A role with only `page.operational-email` can read history but gets 403 on send, schedule, and cancel, and the controls are hidden.

### Verification

- [X] T043 [P] [US4] Tests in `qa/NocIfc.Api.Tests/OperationalEmailControllerTests.cs`: page-only → reads allowed, send/schedule/cancel denied; `email.operational.send` → send allowed, schedule denied; `email.operational.schedule` → schedule/cancel allowed

### Implementation

- [X] T044 [US4] Add `[RequirePermission("email.operational.send")]` to the send, linked follow-up, and attachment-upload routes, and `[RequirePermission("email.operational.schedule")]` to the schedule create/cancel routes, in `src/NocIfc.Api/Controllers/OperationalEmailController.cs`. Apply the remaining research.md R13 ability attributes to their routes (FR-010) and list them in `Documentation/PERMISSIONS.md`
- [X] T045 [P] [US4] Hide the send and schedule controls without the matching IDs in `web/src/pages/OperationalEmailPage.tsx`

**Checkpoint**: Read-only Operational Email access is possible.

---

## Phase 7: User Story 5 — Consistent decisions everywhere (P3)

**Goal**: The same decision on HTTP and WebSocket, with denials logged.

**Independent Test**: Cross-path tests pass, and each denial leaves one Warning log line.

### Verification

- [X] T046 [P] [US5] Cross-path tests in `qa/NocIfc.Api.Tests/AiopsWebSocketHubTests.cs`: for dispatch updates and site-scoped acknowledgement, the same user gets the same decision over WebSocket and HTTP, including site types outside their scope (SC-005)
- [X] T047 [P] [US5] Denial-logging tests in `qa/NocIfc.Api.Tests/PermissionFilterTests.cs` and `AiopsWebSocketHubTests.cs`: one Warning per denial with user, permission ID, and route/message type; nothing written to `audit_log` (FR-022)

### Implementation

- [X] T048 [US5] Inject `ILogger` and log denials in `src/NocIfc.Api/Authorization/PermissionFilters.cs` and `src/NocIfc.Api/Services/AiopsWebSocketHub.cs` (research R11)

**Checkpoint**: All paths share `EffectiveAccess`, and denials can be diagnosed.

---

## Phase 8: Polish & Cross-Cutting

- [X] T049 [P] Rewrite `Documentation/PERMISSIONS.md` around IDs, multiple roles, `system.admin`, area permissions, the Operational Email split, and the last-admin floor
- [X] T050 [P] Update `Documentation/API.md` (contracts/api.md), `Documentation/DATABASE_SCHEMA.md` (new tables, dropped columns), `Documentation/MIGRATION_COMPATIBILITY.md` (forward-only migration, preflight, original-file rollback), `Documentation/FRONTEND.md`, `Documentation/USER_GUIDE.md`
- [X] T051 [P] Update the `AGENTS.md` "Permission Strings" section and add this feature's plan checklist; remove references to the role-name override
- [ ] T052 Run quickstart.md steps 1–4 in full (`dotnet test`, web build, migrate a `data-dev` copy, pre-upgrade restore, `docker compose up --build -d` and the manual scenarios); then run `git diff --check` — Partial 2026-12-10: steps 1–2 done (487 tests, web build, data-dev copy migrated); API smoke-tested against the copy (session `/auth/me`, role create, 409 last-admin, 403 with label, denial log). Not run: `docker compose up` on `./data-dev` (would irreversibly migrate the dev DB shared with `dev-db-opt`) and browser checks.
- [ ] T053 Write the operator-run cutover rehearsal procedure into `Documentation/MAINTENANCE.md`: step 0: run the read-only stored-string query from quickstart.md step 5 and send the output to the agent so `RetiredLegacyKeys`/the map can be completed → copy production `noc_fusion.db` → run the `dev` migrate step with `DATABASE_URL` pointed at the copy → run the quickstart.md step 2 before/after queries → keep the original untouched for rollback. The agent has no production access; the user runs this and reports the result, and the agent does not mark this task done until then

---

## Phase 9: Follow-up — Delete roles (FR-023, user request 2026-12-10)

- [X] T054 Add `identity.roles.delete` to `contracts/permission_catalog.json` and the elevated set in `src/NocIfc.Application/Features/Identity/RoleAccessPolicy.cs`; add `RoleCommands.DeleteAsync` (built-in, full-access delegation, in-use rules) and `IRoleWriter.DeleteAsync`/`SqliteRoleDirectory.DeleteAsync` (assignment and pending-invitation counts, cascade of grants, last-admin check, `role_deleted` audit)
- [X] T055 Add `DELETE /api/v1/user-admin/roles/{name}` with `[RequireAction("identity.roles.delete")]` in `src/NocIfc.Api/Controllers/UserAdminController.cs`; 403 bodies name the actual missing permission
- [X] T056 Add the confirmed **Delete role** button to `web/src/pages/admin/RoleEditor.tsx`, shown for custom roles to holders of `identity.roles.delete`
- [X] T057 Tests in `qa/NocIfc.Application.Tests/RoleCommandsTests.cs`, `qa/NocIfc.Application.Tests/SqliteUserAdminStoreTests.cs`, `qa/NocIfc.Api.Tests/RbacAuthorizationTests.cs`; docs in `Documentation/PERMISSIONS.md`, `API.md`, `USER_GUIDE.md`, and the per-file pages

## Phase 10: Follow-up — Role creation wizard (FR-024, user request 2026-12-10)

- [X] T058 Move shared role types and grant checkbox components to `web/src/pages/admin/RoleGrants.tsx` (adds disabled state for permissions the editor cannot delegate)
- [X] T059 Add `web/src/pages/admin/RoleWizard.tsx`: name → pages → one step per selected page (tabs + page actions) → other permissions → site types → summary; Cancel/Back on every step; create on the summary step
- [X] T060 Make `web/src/pages/admin/RoleEditor.tsx` edit-only with **New role** opening the wizard and selecting the created role; pass the editor's own permissions from `UsersSection.tsx`; update `Documentation/web/src/pages/admin/README.md`, `USER_GUIDE.md`, `FRONTEND.md`

## Dependencies & Execution Order

- **Setup (T001–T002)** → **Foundational (T003–T009)** → **US1 (T010–T033)** → US2, US3, US4, US5 (can run in any order or in parallel once US1 is done) → **Polish**.
- Within US1: tests T010–T014 first; T015 → T016 → T017 → T018; T019 → T020/T021 → T022/T023; T024 → T025/T026/T027 → T028; T029 → T030 → T031/T032; T033 last.
- US2 T037 depends on T035/T036. US3 T040 depends on T022/T023. US4 T044 depends on T024. US5 T048 depends on T024 and T027.

## Parallel Examples

- Foundational: T003 first (it feeds T004); then T005, T007, T008, T009 together after T004.
- US1: T010–T014 together; T025, T026, T027 together after T024; T031 alongside T032.
- After US1: US2 (T035/T036/T038), US3 (T041/T042), US4 (T045) and US5 (T046/T047) on separate files.
- Polish: T049, T050, T051 together.

## Implementation Strategy

1. **MVP = Setup + Foundational + US1.** Ship nothing to production until US1's equivalence test and the quickstart step 2 comparison pass.
2. Add US2 next (P1, high value: removes forced admin over-granting).
3. Add US3 and US4 (P2), then US5 (P3).
4. Polish and the full quickstart on `data-dev`. The production-copy rehearsal (T053) is run by the user before the `main` cutover; the agent has no production access.
