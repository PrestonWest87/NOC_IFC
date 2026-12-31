# `NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs) and [`DatabaseSeeder.Demo.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs)

## Purpose

`Seed(context, SeedOptions, logger)` inserts missing application defaults after migrations. It is run by [`NocIfc.Migrator`](../../../NocIfc.Migrator/Program.md) and replaces the retired Python `bootstrap.py`, producing the same roles, feeds, keywords, and system configuration.

## Stages

Each stage runs independently: a failure is logged, tracked changes are discarded, and the next stage still runs.

1. **Roles and administrator.**
   - The `admin` role is created if missing and always keeps `system.admin` (re-added on every start); its other grants are not reset.
   - `analyst`, `viewer`, and `user-admin` are created with permission IDs only when absent (`role_permissions`, `role_site_types`). Operational Email and Administration are not in the analyst defaults. Defaults are listed in [Permissions](../../../../administration/PERMISSIONS.md#default-roles).
   - The one-time permission-catalog step runs while `system_config.permission_catalog_version < 1`. It resets the analyst baseline, replaces `ai.functions.trigger` with `reports.generate` in custom roles, and fills empty site types (except `user-admin`).
   - The initial `admin` user is created from `DEFAULT_ADMIN_PASSWORD` (BCrypt work factor 13) only when no users exist, and is assigned the `admin` role in `user_roles`.
   - The stage is idempotent on converted databases; it runs on every stack start.
   - The `admin` role is created if missing and always keeps `system.admin` (re-added on every start); its other grants are not reset.
   - `analyst`, `viewer`, and `user-admin` are created with permission IDs only when absent (`role_permissions`, `role_site_types`). Operational Email and Administration are not in the analyst defaults. Fiber Incident Console and its mutation actions are explicitly excluded from the analyst defaults; the new area moderator is not seeded to any role. Defaults are listed in [Permissions](../../../../administration/PERMISSIONS.md#default-roles).
   - The one-time permission-catalog step runs while `system_config.permission_catalog_version < 1`. It resets the analyst baseline, replaces `ai.functions.trigger` with `reports.generate` in custom roles, and fills empty site types (except `user-admin`).
   - The initial `admin` user is created from `DEFAULT_ADMIN_PASSWORD` (BCrypt work factor 13) only when no users exist, and is assigned the `admin` role in `user_roles`.
   - The stage is idempotent on converted databases; it runs on every stack start.
2. **`DEFAULT_ADMIN_EMAIL`.** A valid address initializes the new admin as verified. It also verifies an existing email-less, unverified `admin`, unless the address belongs to another account or admin has a different unverified address. Pending email-change requests are then completed or denied, and an audit event is recorded.
3. **Feeds and keywords.** The seven default RSS feeds and 70 keyword weights are inserted when missing. Existing rows and operator-edited weights are never changed.
4. **System configuration.** One `system_config` row is created if none exists.
5. **Demo data** (`DatabaseSeeder.Demo.cs`). Seeding runs only when `DEMO_SEED_DATA` is true and each target table is empty. It adds 15 synthetic hardware assets, 30 software assets, demo Resource Allocation sites/technicians/equipment, 10 demo network orders/circuits with reciprocal associations, and seven days of hourly dashboard metric history.

Tests: `SeederCreatesDefaultsOnceAndKeepsOperatorEdits` and `SeederVerifiesEmailLessBootstrapAdminAndResolvesPendingRequests`.
