# `NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`](../../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/)

EF Core migrations are the only schema history on `dev` and `dev-c`; Alembic and its Python revisions are retired.

| File | Role |
|---|---|
| `*_Baseline_Alembic_20261125_0025.cs` | Creates the Alembic `20261125_0025` schema for new databases. Adopted databases record it as applied without running it. It was generated once and hand-edited to drop `AUTOINCREMENT` (Alembic integer keys are plain rowid aliases). **Never regenerate or edit it.** |
| `*_RemoveGmailSender.cs` | Drops `system_config.active_smtp_provider` and the `gmail_smtp_*` columns with raw `ALTER TABLE … DROP COLUMN` instead of EF's `DropColumn`, which would rebuild `system_config` and add `AUTOINCREMENT`. Its `Down` re-adds the columns empty. |
| `*_AddResourceManagement.cs` | Creates `personnel` and `equipment` with CHECK constraints for the allowed values and the status/location rules, `ON DELETE RESTRICT` foreign keys to `monitored_locations`/`personnel`, and indexes on the foreign-key columns. Generated unedited; the new tables use `AUTOINCREMENT`. `Down` drops both tables. |
| `*_ResourcePermanentInstallAndHomeBase.cs` | Adds `equipment.is_permanent` (server default `0`), replaces the maintenance-location CHECK so permanent installs may be in `MAINTENANCE`, adds the permanent-requires-`SITE` CHECK, and adds nullable `system_config.resource_home_base_site_id`. Generated unedited; SQLite applies the CHECK changes by rebuilding `equipment` with its rows, while `system_config` only gets `ADD COLUMN`. |
| `*_AddDashboardMetricHistory.cs` | Creates `dashboard_metric_history` (four integer counts with server default `0`) and its unique `recorded_hour` index. Generated unedited; the table uses `AUTOINCREMENT`. `Down` drops it. |
| `*_SplitPersonnelContact.cs` | Replaces `personnel.contact` with nullable `email` and `phone` through raw `ALTER TABLE … ADD/DROP COLUMN` (EF's `DropColumn` would rebuild `personnel`), moving each contact to `email` when it contains `@`, otherwise to `phone`. `Down` restores `contact` from `email`, else `phone`. |
| `*_RenameResourceManagementGrant.cs` | Data-only SQL: renames the `Resource Management` page grant to `Resource Allocation` inside `roles.allowed_pages` with `json_each`/`json_group_array`, keeping order and avoiding a duplicate; `Down` reverses it. |
| `*_AddResourceSiteStatus.cs` | Creates `resource_site_statuses` (Resource Allocation's own per-site status) with a CHECK on `DOWN`/`GOOD`/`DEGRADED` and an `ON DELETE CASCADE` foreign key to `monitored_locations`. Generated unedited. `Down` drops the table. |
| `*_RemoveEquipmentNotReady.cs` | Drops `NOT_READY` from `ck_equipment_status`. Raw SQL first converts existing `NOT_READY` rows: at `CAMPUS`/`OFFSITE` or permanently installed → `MAINTENANCE`, at a `SITE` or with a `TECH` → `DEPLOYED`. EF then rebuilds `equipment` for the new CHECK (nothing references `equipment`, so the rebuild is safe). `Down` restores the wider CHECK; converted rows keep their new status. |
| `*_AddReadinessBrief.cs` | Adds nullable `system_config.readiness_brief` (TEXT) and `readiness_brief_time` (DATETIME) with plain `ADD COLUMN`. Generated unedited. `Down` drops both columns. |
| `*_AddEquipmentCategories.cs` | Creates `equipment_categories`, seeds the three former fixed types with raw SQL, then drops `ck_equipment_category` and adds `ix_equipment_category` and an `ON DELETE RESTRICT` foreign key from `equipment.category` (EF rebuilds `equipment`; nothing references it). `Down` restores the CHECK, which fails while any item uses an added type. |
| `*_AddUserClock24h.cs` | Adds `users.clock_24h` (BOOLEAN NOT NULL, default `false`) with plain `ADD COLUMN`. Generated unedited. `Down` drops the column. |
| `*_AddEquipmentFailedUnavailable.cs` | Adds `FAILED` and `UNAVAILABLE` to `ck_equipment_status` and adds `ck_equipment_unavailable_location`. Generated, with hand-written `Down` SQL that converts the new statuses (as `RemoveEquipmentNotReady` did) before the narrowing table rebuild. |
| `*_AddSapStatusFeedUrl.cs` | Adds nullable `system_config.sap_status_feed_url` (TEXT) with plain `ADD COLUMN`. Generated unedited. `Down` drops the column. |
| `*_ExpandPersonnelStatusConstraint.cs` | Temporarily allows both the old and new personnel statuses; `Down` maps `COMMITTED` back to `ON_SITE` before restoring the old CHECK. |
| `*_ReplacePersonnelStatuses.cs` | Converts existing `ON_SITE` to `COMMITTED` and `RETURNING` to `AVAILABLE`, preserving site associations, then narrows the personnel CHECK. `Down` widens the CHECK; the preceding migration handles the reverse status mapping. |
| `*_AddUserFavorites.cs` | Adds nullable `users.favorites` (TEXT, a JSON array of starred views) with plain `ADD COLUMN`. Generated unedited. `Down` drops the column. |
| `*_AddCloudMaintenanceWindow.cs` | Adds `cloud_outages.is_maintenance` (BOOLEAN NOT NULL, default `false`), `window_start`, and `window_end` (DATETIME) with plain `ADD COLUMN`. Generated unedited. `Down` drops the columns. |
| `*_AddFiberIncidentGisSettings.cs` | Adds write-only GIS link/credential JSON and settings update metadata to `system_config`; no GIS request is made by the migration. |
| `*_FiberIncidentCore.cs` | Creates incident, circuit/span/route/point snapshot, crew identity/assignment, and timeline tables with the documented cascade/restrict relationships and indexes. |
| `*_AddFiberIncidentCommunications.cs` | Creates incident draft and company delivery-history tables; send outcomes link to the existing Operational Email records. |
| `*_AddFiberIncidentArtifacts.cs` | Creates the one-per-incident/type archived artifact table for bounded KMZ bytes and integrity/provenance metadata. |
| `*.Designer.cs`, `NocIfcDbContextModelSnapshot.cs` | EF-generated model snapshots used to compute the next migration. |
| `alembic_20261125_0025.schema` | Embedded normalized snapshot of the Alembic schema; see [`SchemaSnapshot`](../SchemaSnapshot.md). |

New migrations are generated with `dotnet ef migrations add` (see [`NocIfcDbContext`](../NocIfcDbContext.md)) and applied by [`NocIfc.Migrator`](../../../../NocIfc.Migrator/Program.md). Every migration is forward-only. Roll back by restoring the automatic or manual backup taken before upgrading. A table that a later migration creates or rebuilds gets EF's `AUTOINCREMENT` keys, which only stops deleted ids from being reused.
