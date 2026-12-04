# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.cs)

## Reads

Implements [`IResourceStore`](../../../NocIfc.Application/Abstractions/Resources/IResourceStore.md) with raw SQLite against `equipment` and `personnel`. Equipment reads left-join `monitored_locations` for a `SITE` location, and `personnel` plus that tech's `monitored_locations` row for a `TECH` location. Equipment held by a tech therefore always reports the tech's current site, with no copy to keep in sync. Lists are ordered by name (case-insensitive), then ID.

## Writes

Each create, update, and delete runs in one transaction:

1. For update/delete, read the current row (missing → `null`/`false`).
2. Check that a referenced site (`monitored_locations`) or tech (`personnel`) exists; otherwise throw `ArgumentException`.
3. Write the row with `updated_at` = now (`yyyy-MM-dd HH:mm:ss.ffffff` UTC, the shared storage format; `created_at` on insert) and `updated_by` = the actor's username.
4. Insert an `account_audit_events` row: `actor_user_id` = the actor, event type `resource_equipment_created|updated|deleted` or `resource_personnel_*`, and `event_detail` `{resource, id, before, after}` with the resolved entries in snake_case (`before` is null on create, `after` is null on delete). Personnel contact values are included, as the proposal requires before/after values.

`DeletePersonnelAsync` refuses with `InvalidOperationException` while any equipment row has the tech's `tech_id`, naming up to five items (`DescribeNames`, which the facility import also uses). The `ON DELETE RESTRICT` foreign keys and table CHECK constraints are enforced by SQLite as a backstop.

Tests: `SqliteResourceStoreTests` (on a freshly migrated database).
