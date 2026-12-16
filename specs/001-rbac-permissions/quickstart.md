# Quickstart: Validating the RBAC Rewrite

Prerequisites: .NET 10 SDK, Node for `web/`, Docker Compose, `sqlite3`. Work on branch `dev-perms`. Never point these steps at `./data-dev-c` or production; use copies.

## Baseline (2026-12-10, before changes)

`dotnet test`: 88 Api + 362 Application tests pass. `npm run build`: passes (existing chunk-size warning).

## 1. Automated checks

```bash
dotnet test NocIfc.sln
(cd web && npm run build)
git diff --check
```

Expected: all pass. The key tests:
- **Migration equivalence**: per-user effective access is identical before and after on a fixture covering built-in, custom, admin-named, empty-role and orphan-role users (SC-001; research R12).
- **Preflight**: an unmapped legacy key or a missing administrator aborts with a message naming the cause, and the database is unchanged (FR-020).
- **Catalog**: every frozen-map target exists in the catalog; every endpoint attribute names a known ID.
- **Policy tests**: allow/deny for each area permission and for the Operational Email split; WebSocket and HTTP give the same decision (SC-005).
- **Last-admin floor**: 409 `last_administrator` on role edit, reassignment, and deactivation (FR-006).

## 2. Upgrade a copy of the dev database

```bash
mkdir -p /tmp/rbac-check && cp data-dev/noc_fusion.db /tmp/rbac-check/   # disposable copy (stack stopped, or use a backup)
DB=/tmp/rbac-check/noc_fusion.db

# Before: legacy grants per user
sqlite3 "$DB" "SELECT u.username, u.role, r.allowed_pages, r.allowed_actions, r.allowed_site_types
               FROM users u LEFT JOIN roles r ON r.name = u.role ORDER BY u.username;" > /tmp/rbac-before.txt

DATABASE_URL=sqlite:///$DB dotnet run --project src/NocIfc.Migrator   # same as the Compose migrate service: migrate + seed, no args

# After: effective grants per user
sqlite3 "$DB" "SELECT u.username, group_concat(DISTINCT ro.name), group_concat(DISTINCT rp.permission_id)
               FROM users u LEFT JOIN user_roles ur ON ur.user_id = u.id
               LEFT JOIN roles ro ON ro.id = ur.role_id
               LEFT JOIN role_permissions rp ON rp.role_id = ur.role_id
               GROUP BY u.id ORDER BY u.username;" > /tmp/rbac-after.txt
```

Expected: every legacy grant in `rbac-before.txt` appears as its mapped ID in `rbac-after.txt` ([contracts/permission-ids.md](contracts/permission-ids.md)). Roles with `Operational Email` also hold `email.operational.send` and `email.operational.schedule`. Admin-named roles hold `system.admin`. The old columns are gone (`PRAGMA table_info(roles)` and `PRAGMA table_info(users)`).

## 3. Restore a pre-upgrade backup

Restore a backup created before this change (UI restore, which stages through the `restore-preparer` Migrator container, or `docker compose run --rm migrate restore <package> --maintenance-confirmed` against the dev project only). Both paths call `DatabaseMigrator.Migrate`, so the preflight and conversion apply. Expected: the restore completes, and the step 2 "after" query shows converted grants.

## 4. Run the dev stack and exercise it

```bash
docker compose up --build -d      # project noc-ifc-dev, ./data-dev, ports 8102/8503
```

- Sign in as admin: every page opens; the role editor shows the 10 area permissions and the Operational Email abilities.
- Create role `email-sender` (`page.operational-email`, `email.operational.send`) and give a test user `analyst` + `email-sender`: they can send but not schedule, and they keep their analyst pages.
- Give a role only `settings.email-contacts.manage` (plus `page.admin` and `tab.admin.email-contacts`): its holder can replace contacts, and gets 403 naming `backup.manage` on Backup & Restore.
- Try to remove the last admin's role: rejected with `last_administrator`.
- Check `docker compose logs api` for a Warning line on each denial (FR-022).

## 5. Production cutover rehearsal (operator-run, out of band)

The implementing agent has no production access; the user runs this step and reports the outcome.

**Step 0 (run before implementation if possible):** list the distinct stored grant strings, read-only, and send the output to the agent so `RbacLegacyPermissionMap`/`RetiredLegacyKeys` match production:

```bash
sqlite3 -readonly noc_fusion.db "SELECT DISTINCT value FROM roles, json_each(roles.allowed_pages)
  UNION SELECT DISTINCT value FROM roles, json_each(roles.allowed_actions) ORDER BY 1;"
```

Copy the production `noc_fusion.db`, run the `dev` migrate step against the copy (`DATABASE_URL` pointed at it), run step 2's queries on it, and keep the original file untouched as the rollback path (Clarification 0).
