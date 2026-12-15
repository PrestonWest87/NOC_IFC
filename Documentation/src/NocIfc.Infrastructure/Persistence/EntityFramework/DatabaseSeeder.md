# `NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs) and [`DatabaseSeeder.Demo.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.Demo.cs)

## Purpose

`Seed(context, SeedOptions, logger)` inserts missing application defaults after migrations. It is run by [`NocIfc.Migrator`](../../../NocIfc.Migrator/Program.md) and replaces the retired Python `bootstrap.py`, producing the same roles, feeds, keywords, and system configuration.

## Stages

Each stage runs independently: a failure is logged, tracked changes are discarded, and the next stage still runs.

1. **Roles and administrator.**
   - The `admin` role is always reset to every page and every action/tab from `contracts/permission_catalog.json`, plus the default site types and every `monitored_locations.loc_type` in use.
    - `analyst`, `viewer`, and `user-admin` are created only when absent. Operational Email, Settings, Fiber Incident Console, and the new incident action grants are not in the analyst defaults.
   - The one-time permission-catalog conversion runs while `system_config.permission_catalog_version < 1`. It resets the analyst baseline, replaces `Action: Trigger AI Functions` with `Action: Generate Reports` in custom roles, and fills empty site types (except `user-admin`).
   - The initial `admin` user is created from `DEFAULT_ADMIN_PASSWORD` (BCrypt work factor 13) only when no users exist.
2. **`DEFAULT_ADMIN_EMAIL`.** A valid address initializes the new admin as verified. It also verifies an existing email-less, unverified `admin`, unless the address belongs to another account or admin has a different unverified address. Pending email-change requests are then completed or denied, and an audit event is recorded.
3. **Feeds and keywords.** The seven default RSS feeds and 70 keyword weights are inserted when missing. Existing rows and operator-edited weights are never changed.
4. **System configuration.** One `system_config` row is created if none exists.
5. **Demo data** (`DatabaseSeeder.Demo.cs`). Only with `DEMO_SEED_DATA` true, each only when its tables are empty: 15 synthetic hardware and 30 software assets, demo Resource Allocation sites/techs/equipment, 10 demo network orders/circuits with reciprocal associations, and seven days of hourly dashboard metric history.

Tests: `SeederCreatesDefaultsOnceAndKeepsOperatorEdits` and `SeederVerifiesEmailLessBootstrapAdminAndResolvesPendingRequests`.
