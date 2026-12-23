# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.cs)

## Reads

Implements [`IResourceStore`](../../../NocIfc.Application/Abstractions/Resources/IResourceStore.md) with raw SQLite against `equipment`, `personnel`, and `system_config.resource_home_base_site_id`. Equipment reads left-join `monitored_locations` for a `SITE` location, and `personnel` plus that tech's `monitored_locations` row for a `TECH` location. Equipment held by a tech therefore always reports the tech's current site, with no copy to keep in sync. Lists are ordered by name (case-insensitive), then ID. `GetFiberSitesAsync` returns named monitored sites whose `loc_type` contains "fiber" (any case), left-joined to `resource_site_statuses` for the operator's status and comment (no row reads as `GOOD`), and sets each site's `EquipmentStatus` from the current equipment with `ResourceRules.EquipmentStatus`; equipment status is never stored. It reads nothing from the AIOps tables. `SetSiteStatusAsync` upserts the operator's status and comment with the acting user and audits `resource_site_status_updated` (before/after), returning null for an unknown site. Equipment and tech writes never touch site statuses. Equipment writes also check that the category exists in `equipment_categories` (422 otherwise). Equipment types are read in `sort_order` with each type's item count. Create rejects a taken key or a label already used in any case, and appends the type to the end of the list. Rename rejects a taken label. Delete refuses a type any equipment uses. Each change is audited (`resource_equipment_category_created`/`_updated`/`_deleted`). `GetReadinessBriefAsync`/`SaveReadinessBriefAsync` read and write `system_config.readiness_brief` and `readiness_brief_time` on the first row. `GetSiteIdsByNameAsync` returns every monitored site's ID by name (case-insensitive) for CSV import. The home base reads as LR Campus when unset, or when the stored ID no longer matches a site.

## Writes

Each create, update, and delete runs in one transaction:

1. For update/delete, read the current row (missing → `null`/`false`).
2. Check that a referenced site (`monitored_locations`) or tech (`personnel`) exists; otherwise throw `ArgumentException`.
3. Write the row with `updated_at` = now (`yyyy-MM-dd HH:mm:ss.ffffff` UTC, the shared storage format; `created_at` on insert) and `updated_by` = the actor's username.
4. Insert an `account_audit_events` row: `actor_user_id` = the actor, event type `resource_equipment_created|updated|deleted|returned`, `resource_personnel_created|updated|deleted|returned`, or `resource_home_base_updated`. `event_detail` is `{resource, id, reason, before, after}` with the resolved entries in snake_case (`before` is null on create, `after` is null on delete, and `reason` is set only for automatic returns). Personnel email and phone values are included, as the proposal requires before/after values.

`personnel.off_duty_until` is stored in the shared UTC SQLAlchemy date-text format. `ExpireOffDutyPersonnelAsync` selects rows whose status is `OFF_DUTY` and whose end is at or before `nowUtc`; in one transaction it sets them to `AVAILABLE`, clears the end, stamps `updated_by` as `System (Off-duty End Reached)`, and writes `resource_personnel_off_duty_expired` with a null `actor_user_id` and before/after snapshots. Repeated runs are idempotent.

## Returning to the home base

Deletes never fail because of references; whatever pointed at the deleted record moves to the home base (`CAMPUS`):

- `DeletePersonnelAsync` returns the tech's equipment, then deletes the tech.
- `ReturnSiteReferencesToHomeBaseAsync` runs inside the site-deleting transaction of the [facility replace import](SqliteFacilityDirectoryStore.md) and [Danger Zone clear](SqliteDangerZoneStore.md). It clears the home-base setting if it is that site, moves techs at the site to `CAMPUS` (their equipment follows them), and returns equipment located at the site.

Returned equipment loses its site, tech, custodian, and permanent flag. `DEPLOYED` equipment cannot be at the home base, so it goes into `MAINTENANCE` and its status description says why ("Returned to home base automatically because … Check it before redeploying."). Other statuses and descriptions are kept. Each move writes a `*_returned` audit event with the reason.

The `ON DELETE RESTRICT` foreign keys and table CHECK constraints are enforced by SQLite as a backstop.

Tests: `SqliteResourceStoreTests` (on a freshly migrated database).
