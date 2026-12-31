# SQLite Migration Compatibility and Safety

## Current behavior

EF Core migrations own the schema on `dev`. The one-shot `migrate` service ([`NocIfc.Migrator`](../src/NocIfc.Migrator/Program.md)) runs before the API, Worker, and Webhook. Compose starts them only after it exits successfully, and they become ready only at the latest EF migration this build contains. The hosts never migrate.

[`DatabaseMigrator`](../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.md) accepts four starting points:

| Database | Result |
|---|---|
| Missing or empty file | The baseline migration `Baseline_Alembic_20261125_0025` creates the schema, then later migrations run. |
| Created by the retired Python/Alembic tooling at `20261125_0025` (production, or a Python-era backup) | **Adopted.** An exact snapshot is recorded as the EF baseline. A narrowly recognized legacy shape from the initial Alembic compatibility migration is validated and normalized in the same transaction before recording the baseline. Unknown schema differences are refused. |
| Already EF-managed | Pending migrations are applied under EF's SQLite migration lock. |
| Any other Alembic revision, an unrecognized schema, or tables without migration history | Refused before any change, with the reason (and the schema diff, for a mismatch). |

The baseline migration reproduces the canonical Alembic schema exactly. It preserves column types, nullability, server defaults, keys without `AUTOINCREMENT`, inline unique constraints, indexes, and foreign keys. A test compares a fresh EF database with the embedded snapshot on every build.

For legacy databases, adoption tolerates only known `20261002_0001` additions:

- their declared defaults, including SQLite's equivalent `0`/`1` boolean literals;
- `TIMESTAMP` date columns;
- nullable `users.created_at`, but only when every row has a value;
- integer-affinity `monitored_locations.priority`, but only when stored values are text.

Adoption also tolerates and preserves two known non-unique lookup indexes: `node_aliases(is_verified)` and `node_aliases(mapped_location_name)`.

The initial migration may have left the unused `jms_crime_incidents` table. Adoption preserves this table and excludes it from the EF schema comparison.

If the legacy crime-dispatch column is missing, adoption adds it, marks existing incidents undispatched, and creates its index. If the legacy node-alias index is unique, adoption changes it to the non-unique index in the EF baseline. Extra known node-alias lookup indexes are left intact. These repairs, plus `__EFMigrationsHistory`, are committed in one transaction; no existing table or row is deleted.

## EF migrations after the baseline

| Migration | Change | Data effect |
|---|---|---|
| `RemoveGmailSender` | Drops `system_config.active_smtp_provider` and the seven `gmail_smtp_*` columns with plain `ALTER TABLE … DROP COLUMN`, so the rest of the table is not rebuilt. | Deletes the saved Gmail OAuth client ID, client secret, and refresh token. Installs that had Gmail selected must configure the SMTP relay. Delivery history keeps its `smtp_provider` values. **This is the first schema-changing migration: the Python release cannot run on the database afterwards.** |
| `AddResourceManagement` | Creates the `personnel` and `equipment` tables (CHECK constraints, `ON DELETE RESTRICT` foreign keys, foreign-key indexes). | Additive only; existing tables and rows are untouched. |
| `ResourcePermanentInstallAndHomeBase` | Adds `equipment.is_permanent` and its CHECK constraints (EF rebuilds `equipment`, copying every row), and adds nullable `system_config.resource_home_base_site_id` with a plain `ALTER TABLE … ADD COLUMN`. | Existing equipment gets `is_permanent = 0`; the home base starts unset (LR Campus). |
| `AddDashboardMetricHistory` | Creates `dashboard_metric_history` (one row per UTC hour, a unique index on `recorded_hour`). | Additive only; trendlines start empty and fill as the Worker samples. |
| `SplitPersonnelContact` | Replaces `personnel.contact` with nullable `personnel.email` and `personnel.phone`, using plain `ALTER TABLE … ADD/DROP COLUMN` so the table is not rebuilt. | A contact containing `@` moves to `email`; any other contact moves to `phone`. Values that are not a valid email or phone (for example a radio channel) are kept, and the tech editor asks for a valid value at the next save. `Down` copies `email`, else `phone`, back into `contact`. |
| `RenameResourceManagementGrant` | Data only: no schema change. | In each role's `allowed_pages` JSON array, renames `Resource Management` to `Resource Allocation`, keeping array order and dropping the old entry when the role already has the new one. Rows that are not JSON arrays are left alone. `Down` renames it back. |
| `AddResourceSiteStatus` | Creates `resource_site_statuses` (CHECK on the three statuses, `ON DELETE CASCADE` foreign key to `monitored_locations`). | Additive only; every existing fiber site reads as `GOOD` until someone sets it. `Down` drops the table. |
| `RemoveEquipmentNotReady` | Narrows `ck_equipment_status` to `READY`, `DEPLOYED`, `MAINTENANCE` (EF table rebuild of `equipment`). | Existing `NOT_READY` equipment becomes `MAINTENANCE` at the home base, offsite, or when permanently installed, and `DEPLOYED` at a site or with a tech. Not reversible for those rows: `Down` allows `NOT_READY` again but does not restore it. |
| `AddReadinessBrief` | Adds nullable `system_config.readiness_brief` and `readiness_brief_time`. | Additive only; there is no brief until one is generated. |
| `AddEquipmentCategories` | Adds `equipment_categories` and replaces the `equipment.category` CHECK with a foreign key to it (EF table rebuild of `equipment`). | The three former types are seeded first, so every existing item keeps its type. `Down` fails while any item uses an added type; recategorize those items first. |
| `AddUserClock24h` | Adds `users.clock_24h` (BOOLEAN NOT NULL DEFAULT 0). | Additive only; every existing user starts with the 12-hour clock. `Down` drops the column. |
| `AddSapStatusFeedUrl` | Adds nullable `system_config.sap_status_feed_url`. | Additive only; NULL falls back to `SAP_STATUS_FEED_URL`. `Down` drops the column. |
| `AddEquipmentFailedUnavailable` | Widens `ck_equipment_status` with `FAILED` and `UNAVAILABLE` and adds `ck_equipment_unavailable_location` (`UNAVAILABLE` requires `OFFSITE`); EF rebuilds `equipment`, copying every row. | Additive for existing rows. `Down` converts `FAILED`/`UNAVAILABLE` rows to `MAINTENANCE` (home base, offsite, or permanent install) or `DEPLOYED` (site or tech) before narrowing; that conversion is not reversible. |
| `AddUserFavorites` | Adds nullable `users.favorites` (TEXT). | Additive only; every existing user starts with no starred pages. `Down` drops the column. |
| `AddArticleScoringAndSourceSync` | Adds article assessment columns, `feed_sources.reliability_tier`, `internal_risk_snapshots.scoring_details_json`, and `threat_source_sync_state`. | Copies each existing effective article `score` to `legacy_score` once; defaults prior articles to `legacy`, manual boosts to `0`, and feed tiers to neutral `unknown`. It does not rescore articles; use the separate offline Migrator rescore command after a verified backup with writer hosts stopped. |
| `AddCloudMaintenanceWindow` | Adds `cloud_outages.is_maintenance` (BOOLEAN NOT NULL, default `false`) and nullable `window_start`/`window_end` (DATETIME). | Additive only; existing rows read as incidents until the next cloud status sync reclassifies them. `Down` drops the columns. |
| `ExpandPersonnelStatusConstraint` | Temporarily allows both the old and new personnel statuses. | No row changes. `Down` maps `COMMITTED` to `ON_SITE` before restoring the old CHECK. |
| `ReplacePersonnelStatuses` | Maps `ON_SITE` to `COMMITTED`, `RETURNING` to `AVAILABLE`, then narrows the personnel CHECK to `AVAILABLE`, `EN_ROUTE`, `COMMITTED`, and `OFF_DUTY`. | Site associations and equipment links are preserved. `Down` widens the CHECK; the preceding migration maps `COMMITTED` back to `ON_SITE`. The old `RETURNING` distinction is not recoverable. |
| `ConvertToRoleBasedAccess` | Creates `role_permissions`, `role_site_types`, and `user_roles`; converts legacy grants; drops `roles.allowed_pages`, `roles.allowed_actions`, `roles.allowed_site_types`, `users.role`, and `ix_users_role` with plain `ALTER TABLE … DROP COLUMN` so `users` and `roles` are not rebuilt. | Every user keeps exactly the access the legacy session resolver gave them (see below). **Forward-only:** `Down` throws; roll back by restoring the database file or backup taken before the upgrade. |
| `GrantRbacFollowUpPermissions` | Data only: inserts `role_permissions` rows. Roles with `page.resources` get the four `tab.resources.*` tabs; roles with `reports.dispatch` get `reports.library.manage`; roles with `settings.assets.manage` get `page.admin` and `tab.admin.assets`; roles with `backup.manage` get `page.admin` and `tab.admin.backup`; roles with `aiops.data.clear` and `tab.admin.danger` get `page.admin`. | Keeps every role's access after routes gained tab or library checks. `Down` removes only the five IDs this release introduced; page and tab grants that may predate it stay. |
| `AddFiberIncidentGisSettings` | Adds nullable `system_config.gis_links_json`, `gis_credential_json`, `updated_at_utc`, and `updated_by`. | Additive only; links/credentials remain unset until configured. No endpoint is probed during migration or settings save. |
| `FiberIncidentCore` | Creates incident, circuit/span/route/point snapshot, legacy individual-crew identity/assignment, and timeline tables with their indexes and cascade/restrict foreign keys. | Additive only; existing application tables and rows are untouched. The legacy crew tables remain in the schema but current application paths do not use them. |
| `AddFiberIncidentCommunications` | Creates incident update draft and company delivery-history tables. | Additive only; sent Operational Email records remain in their existing tables. |
| `AddFiberIncidentArtifacts` | Creates the one-per-incident/type archived artifact table, including bounded KMZ BLOB metadata. | Additive only; no existing rows or backup conventions change. |
| `AddFiberIncidentAiBrief` | Adds nullable `fiber_incidents.ai_brief` (TEXT) and `ai_brief_generated_at_utc` (DATETIME). | Additive only; existing incidents have no brief until one is generated. `Down` drops both columns. |
| `FiberNetworkDatabaseSettings` | Adds nullable SQL Server connection JSON, write-only password, and point/cable table-mapping JSON to `system_config`. | Additive only; the existing legacy GIS settings remain untouched. No SQL Server connection is opened by the migration. |
| `FiberIncidentSectionSpanLabels` | Adds nullable `fiber_incident_sections.span_number` and `section` (VARCHAR(128)). | Additive only; existing sections keep NULL labels and still show their cable name. |
| `FiberIncidentCrewGroups` | Creates `fiber_incident_companies`, `fiber_incident_crew_types`, and `fiber_incident_crew_groups`, including unique configuration/group indexes and restrictive/cascade foreign keys. | Additive only; no old individual-crew data is converted. The prior identity/assignment tables remain in the schema but the current application no longer reads or writes them. |
| `AddCrewTypeLeadContacts` | Adds nullable `lead_name`, `phone`, and `email` fields to `fiber_incident_crew_types`. | Historical schema change. Existing rows initially had NULL contacts; any values saved before the next migration are moved to matching incident groups by `MoveCrewTypeContactsToIncidentGroups`. |
| `MoveCrewTypeContactsToIncidentGroups` | Adds nullable `lead_name`, `phone`, and `email` to `fiber_incident_crew_groups`, copies each crew type's saved contact to every existing incident group that references it, then drops the three crew-type columns with native `ALTER TABLE … DROP COLUMN`. | Existing group contacts become incident-owned snapshots; a type with no matching group has no destination, so its contact is discarded when the type columns are removed. Forward-only; restore a pre-migration backup to roll back. |
| `AddInfrastructureStability` | Creates `infrastructure_stability` (one row per metric and UTC hour, a unique index on both). | Additive only; the Global Dashboards Infrastructure tab is empty until a SolarWinds stability report is imported. |
| `AddInfrastructureChangeRequests` | Creates `infrastructure_change_requests` (the imported Helix change calendar, a unique index on `display_id`). | Additive only; Planned changes is empty until a Helix calendar is imported. |
| `AddInfrastructureMops` | Creates `infrastructure_mops` (Intrusive MOPs, indexed on `mop_date`, with a unique nullable `source_email_id` for MOPs added from Fiber Maintenance Notifications). | Additive only; the Intrusive MOPs panel is empty until one is added. |
| `AddInfrastructureStabilityDevices` | Creates `infrastructure_stability_devices` (unique `metric`, `node`, `interface`; index on `node`), adds nullable `infrastructure_stability.device_id` (FK, ON DELETE CASCADE; SQLite rebuilds the table to add it), and replaces the unique (`metric`, `sampled_at`) index with unique (`device_id`, `sampled_at`) plus an index on `sampled_at`. | Existing rows keep their data with a null `device_id` (metric-level hours); the next import of a per-device report deletes them for the hours it covers. `Down` deletes per-device samples before restoring the old index. |
| `AddInfrastructureStabilityBriefThinkingOverride` | Adds nullable `system_config.llm_infrastructure_stability_brief_enable_thinking` (BOOLEAN). | Additive only; NULL inherits the shared vLLM reasoning mode; true/false overrides it for the Infrastructure Stability Brief. |
| `AddResourceSiteStatusNote` | Adds nullable `resource_site_statuses.note` (VARCHAR(500)) and deletes rows with no `updated_by`, which the old equipment recompute wrote. | Operator statuses are kept. The deleted rows held only derived values that the previous release also ignored on read, so nothing is lost. `Down` drops the column only. |
| `AddPersonnelOffDutyExpiry` | Adds nullable `personnel.off_duty_until` (DATETIME). | Additive only; existing technicians remain without a scheduled return. New end times are stored as UTC instants; the Worker returns due OFF_DUTY technicians to AVAILABLE and audits each change. |
| `AddLlmCompletionCache` | Idempotently creates `llm_completion_cache` and its `expires_at_utc` index. | Additive only; the disposable cache starts empty and warms as complete responses are requested. |
| `AddLlmThinkingMode` | Adds nullable `system_config.llm_enable_thinking` (BOOLEAN). | Additive only; existing deployments retain provider-default reasoning behavior until an administrator selects Enable or Disable. |
| `AddRemotePersonnelSiteKind` | Widens `ck_personnel_site_kind` to include `REMOTE` (SQLite rebuilds `personnel`, copying existing records). | Existing personnel and site assignments are preserved. `REMOTE` has no `site_id`; `Down` maps remote technicians to `CAMPUS` before narrowing the CHECK. |
| `AddBriefLlmThinkingOverrides` | Adds five nullable per-brief vLLM reasoning overrides to `system_config`; existing global reasoning is unchanged. | Additive only. NULL means inherit the shared reasoning mode (which may itself use the provider default); brief-specific true/false overrides it. |
| `RetireThreatHuntingAndElastic` | Removes the retired `elastic_events` and `extracted_iocs` tables, six Elastic columns from `system_config`, Threat Hunting page/tab grants, and the `elastic_sync` scheduler row. | Destructive and forward-only: retired event/indicator rows, saved Elastic values, grants, and scheduler override are deleted. Articles, CISA KEV rows, and Reporting article search remain. `Down` throws; restore a verified pre-migration backup to roll back. |
| `AddMicrosoftSsoAuthentication` | Creates `microsoft_sso_identities` for one-to-one local-user/Entra object links, `microsoft_sso_flows` for expiring, single-use hashed handoff codes, and `microsoft_sso_settings` for the optional administrator-managed Entra configuration. | Additive only; existing users and login behavior are unchanged. Restore preparation invalidates pending SSO flows but preserves established identity links. Saved Auth settings are included in database backups. `Down` throws to protect saved links. |

A test pins the fresh schema to the Alembic baseline plus exactly the changes in this table.

## Role-based access conversion

`ConvertToRoleBasedAccess` converts legacy role data with the frozen map in `RbacLegacyPermissionMap` (never read from the live catalog, so the migration's result cannot change later). It reproduces the legacy session resolver exactly, verified for each user by `RbacMigrationTests` on an EF database and on an adopted Alembic `20261125_0025` database:

- Page keys convert only from `allowed_pages`; `Action:`/`Tab:` keys only from `allowed_actions`. A key stored in the other column granted nothing before and is dropped.
- A list that is not a valid JSON array of strings contributed nothing before and converts to nothing.
- The `Operational Email` page converts to `page.operational-email` plus `email.operational.send` and `email.operational.schedule`. `Resource Management` converts to `page.resources`.
- Roles named `admin` or `administrator` (any case) receive `system.admin`.
- Each user is assigned the role whose name exactly matches `users.role`. A user whose role name is `admin`/`administrator` in any case but has no exact role row is assigned the `admin` role (created if missing). Users with an empty, NULL, or unknown role name had no grants and get no assignment.
- Site types convert from `allowed_site_types` with the same list rules.

**Preflight.** Before the migration is applied, `DatabaseMigrator` checks the legacy data and stops, changing nothing, when:

- a stored grant string is neither in the map nor in `RbacLegacyPermissionMap.RetiredLegacyKeys` (strings that already granted nothing, such as `Action: Train ML Model`; these are dropped and counted in the log), or
- the database has users but no active user with an administrator role name.

The error names the unmapped strings. The same preflight runs for the Compose `migrate` service, the UI restore preparer, and the offline `migrate restore` command, so pre-upgrade backups convert identically. Before the production cutover, list production's stored strings read-only (see [Maintenance](../operations/MAINTENANCE.md#role-based-access-cutover-rehearsal)) and extend `RetiredLegacyKeys` if needed.

## Data conventions carried over

Rows written through EF keep the existing data's storage conventions: `yyyy-MM-dd HH:mm:ss.ffffff` date text, app-applied column defaults from `contracts/column_defaults.json`, and on-update timestamps. See [`NocIfcDbContext.SqlAlchemyCompatibility`](../src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.SqlAlchemyCompatibility.md). The raw-SQL stores under `Persistence/Sqlite/` use the same format.

## Rollback and the point of no return

- **Exact-snapshot adoption** only adds `__EFMigrationsHistory`, which SQLAlchemy and Alembic ignore. Recognized legacy-shape adoption also applies the additive crime-dispatch repair and aligns the node-alias index in the same transaction; it preserves existing rows and the historical JMS table.
- **The first schema-changing EF migration is not.** Alembic does not know the new schema afterwards. Retire the Python release before shipping one, and take an encrypted backup immediately before upgrading.
- Migrations are forward-only. Roll back by restoring the pre-upgrade backup, never by editing `__EFMigrationsHistory` or `alembic_version`.
- Databases and backups older than Alembic `20261125_0025` cannot be adopted now that the Python tooling is removed. Upgrade any you need to keep with the final Python release first.

## Failure behavior

A refused schema or data check leaves the database exactly as it was. The recognized legacy repairs and baseline history are one transaction. A failed EF migration rolls back that migration's transaction. In either case `migrate` exits 1, Compose does not start the hosts, and the reason is in `./compose-main.sh logs migrate`. Fix the reported problem, or restore a backup, and rerun `./compose-main.sh up -d`.

## History: retired Alembic revisions

The schema that EF adopts was built by 25 Alembic revisions, now removed from the repository. They are summarized here so the shape of existing data stays explainable.

The initial adoption revision (`20261002_0001`) was designed for:

- An empty SQLite database: create the frozen baseline in `migrations/schema_v1.py`.
- A pre-Alembic application database: keep existing tables and rows, create missing baseline tables, add the historical columns in the revision's explicit compatibility map, add missing indexes, and run the listed one-time data conversions.
- A partially applied adoption: inspect objects and add only absent known objects so the revision can be retried.

Revision `20261002_0002` adds nullable `registration_invites.revoked_at` only when that column is absent. Revision `20261005_0003` adds non-null, false-default `solarwinds_alerts.needs_dispatch` only when absent, preserving all existing alert rows. Revision `20261005_0004` backfills `timeline_events.site_name` only for legacy Webhook/Alert rows whose generated alert format ends with an exact monitored-location name; unrecognized or ambiguous messages remain unscoped. Revision `20261013_0005` adds nullable `solarwinds_alerts.onpage_sent_at` to record successful paging without changing existing alert state. Revision `20261102_0006` adds the administrator-managed `monitored_location_contacts` table and site lookup index. Revision `20261103_0007` adds provider attempt/validator fields to `geojson_cache` and NWS CAP lifecycle fields to `regional_hazards`; pre-existing unverified rows receive status `unknown` and are not presented as verified active alerts. Revision `20261105_0008` adds nullable environment-override fields for alert destinations and Elastic integration plus a legacy-compatible LLM provider default. Revision `20261110_0009` creates the initial Operational Email tables. Revision `20261110_0010` adds administrator-managed signatures and nullable signature snapshot columns, and refreshes shipped template bodies only when they still exactly match prior defaults. Revision `20261111_0011` creates the Fiber/ONPAGE email contact and network-order/circuit tables without changing existing records. Revision `20261111_0012` refreshes shipped Operational Email subjects/bodies only when they exactly match prior defaults; administrator-customized text is preserved. Revision `20261112_0013` adds the selectable email sender and delivery-provider snapshots, stable cloud incident IDs/status codes, the Microsoft 365 feed-freshness table, and a unique provider/incident index. Revision `20261112_0014` adds Gmail OAuth client/refresh-token fields, clears legacy Gmail App Password values, and falls back to the existing SMTP profile if Gmail had been selected without complete OAuth credentials. All additions preserve existing data; no table or column is dropped or renamed.

Revision `20261116_0015` conditionally refreshes shipped Fiber email bodies for the new recipient and field rules. It changes only exact shipped defaults and preserves administrator-customized text; it adds no tables or columns.

Revision `20261117_0016` removes Company placeholders from saved Fiber email defaults and moves the change-department placeholder to Maintenance Notification. It preserves the remaining customized text and adds no tables or columns.

Revision `20261117_0017` removes A/Z placeholders from saved Fiber Outage, ONPAGE, follow-up, and resolution defaults while retaining other customized text. It adds no tables or columns.

Revision `20261117_0018` adds Operational impact to Maintenance Notification and Fiber details to Maintenance Complete, retaining other customized text. It adds no tables or columns.

Revision `20261117_0019` removes Network Orders placeholders from shipped Fiber Outage subjects so circuit IDs remain optional.

Revision `20261118_0020` adds `network_order_circuits.associated_circuit_network_order_ids` with an empty-list default, preserving existing reference rows.

Revision `20261120_0021` refreshes untouched Fiber Maintenance and Maintenance Start template bodies to pair each circuit ID with its A/Z locations. Administrator-customized bodies are preserved; no tables or columns are added.

Revision `20261120_0022` adds nullable batch group/company metadata to Operational Email rows so one selectable Fiber Maintenance or Fiber Outage source can represent its company-specific deliveries. Existing rows are retained and remain individually selectable.

Revision `20261123_0023` consolidates untouched Maintenance Notification, Maintenance Start, and Maintenance Complete impact wording into Expected impact. It updates only exact shipped defaults, preserves customized wording, and adds no tables or columns.

Revision `20261125_0024` adds `operational_emails.bcc_copy_only` with a false default. Existing message and schedule rows remain ordinary deliveries; new BCC-only snapshots can carry circuit-filtered bodies without changing other recipients' message content, using Global From in To.

Revision `20261125_0025` conditionally refreshes the shipped Fiber Outage ONPAGE body with optional Rcount, Maps URL, and Closest Hand Hole placeholders and removes the unused Current status lines from shipped follow-up/resolution bodies. Administrator-customized bodies and all schema objects are preserved.

### One-time data changes made by the Alembic revisions

The packaged revisions perform these intentional backfills:

- Fill missing user `created_at` timestamps with the migration time.
- Fill missing `last_login_at` from a user's latest existing session, and fill missing `last_activity_at` from `last_login_at` when available.
- Mark old registration invitations with no email as used so they cannot be registered from.
- Convert numeric monitored-location priorities to the current `P1-Critical` through `P5-Planning` labels.
- Backfill legacy webhook alert site names only when the generated message format and exact monitored-location suffix are both recognized (revision `20261005_0004`).
- Create the site-contact table and its location index without altering existing monitored-location rows (revision `20261102_0006`).
- Mark pre-lifecycle NWS hazard rows `unknown` while adding nullable CAP timestamps/references, coverage precision, and active/inactive lifecycle state (revision `20261103_0007`).
- Add nullable provider health/conditional-request fields to existing GeoJSON cache rows without replacing cached payloads (revision `20261103_0007`).
- Add nullable operational integration overrides and the default OpenAI-compatible provider field without rewriting existing settings (revision `20261105_0008`).

These updates do not remove existing rows. The legacy permission-catalog conversion runs in the seeder (`DatabaseSeeder`) and is version-gated so operator-edited grants are not repeatedly rewritten.
