# `NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs)

## Purpose

The EF Core context for the shared SQLite database: one `DbSet` per EF-mapped application entity and its table, column, index, and relationship mapping. It was scaffolded from the Alembic `20261125_0025` schema and is now maintained by hand alongside migrations, including RBAC and Fiber Incident state. Scaffolding it again would overwrite those edits.

Behavior corrections that make EF match the existing data live in the partial class [`NocIfcDbContext.SqlAlchemyCompatibility.cs`](NocIfcDbContext.SqlAlchemyCompatibility.md). Entity classes are under [`Entities/`](Entities/README.md), and migrations under [`Migrations/`](Migrations/README.md).

## Hand-maintained mapping decisions

These were added after scaffolding and are not obvious from the entity classes:

- `equipment.category` is a foreign key to `equipment_categories.key` with `ON DELETE RESTRICT`. Equipment types are administrator-managed data, so a type that is in use cannot be deleted (this replaced a fixed `CHECK`).
- `equipment` CHECK constraints tie status to location: `MAINTENANCE` needs `CAMPUS`/`OFFSITE` or a permanent install, `DEPLOYED` needs `SITE`/`TECH`, `UNAVAILABLE` needs `OFFSITE`, and `is_permanent` needs `SITE`.
- `personnel.site_kind` allows `CAMPUS`, `SITE`, and `REMOTE`; the `site_id` CHECK requires an ID exactly for `SITE`. `REMOTE` is not a `monitored_locations` row.
- `resource_site_statuses` holds the operator's status and optional `note` (VARCHAR(500)), keyed by `site_id` (not generated), and cascades on site delete. It is separate from AIOps site health.
- `system_config.resource_home_base_site_id` is a logical reference to `monitored_locations.id` with no foreign key, because adding one would rebuild `system_config`. [`SqliteResourceStore`](../Sqlite/SqliteResourceStore.md) resets the home base when Facilities removes that site, and reads any other dangling ID as the default home base.
- `dashboard_metric_history.recorded_hour` has a unique index: one row per hour, updated in place.
- `personnel.off_duty_until` is nullable `DATETIME`, stored in the same SQLAlchemy-compatible UTC text format as other timestamps; the additive `AddPersonnelOffDutyExpiry` migration leaves existing techs without a scheduled return.

Fiber Incident Console adds forward-only tables for incident/circuit/route/span/point snapshots, name-only company and crew-type configuration, counted incident crew groups with incident-specific lead contacts, timeline rows, company-scoped communication drafts/deliveries, and the KMZ artifact. The original EF migration-owned individual-crew identity/assignment tables remain mapped for schema history but are inactive and are no longer read or written by the application. Legacy GIS settings, application branding JSON, and the current SQL Server connection/password/table mappings are nullable `system_config` columns. The SQL password is write-only at the API boundary; raw-SQL settings stores use the same names/types as this model.

`system_config.llm_enable_thinking` is a nullable boolean added by `AddLlmThinkingMode`. It stores the shared vLLM reasoning override (NULL means provider default); it has no application-side default. `AddBriefLlmThinkingOverrides` adds nullable per-brief overrides for Regional Grid weather, Global, Unified, Internal, and Resource Readiness briefs. `AddInfrastructureStabilityBriefThinkingOverride` adds the corresponding nullable Infrastructure Stability override. A null per-brief value inherits the shared setting.

## Adding or changing schema

1. Edit the entity class and its mapping here (or add a new entity).
2. Run `dotnet ef migrations add <Name> --project src/NocIfc.Infrastructure --startup-project src/NocIfc.Infrastructure --output-dir Persistence/EntityFramework/Migrations`.
3. Review the generated SQL. SQLite rebuilds a table for most column changes, so check large tables and foreign keys.
4. If the column needs an application-side default, add it to `contracts/column_defaults.json` (or to [`EntityDefaults.cs`](EntityDefaults.md) for a non-nullable value column whose default is not 0/false).

The existing raw-SQL stores under `Persistence/Sqlite/` still read and write the same tables. Keep their SQL in step with any schema change until they move to EF.
