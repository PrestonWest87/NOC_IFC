# `NocIfc.Infrastructure/Persistence/EntityFramework/Entities/`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/`](../../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/)

One plain entity class per EF-mapped application table. The first 45 were scaffolded from the Alembic `20261125_0025` schema; `Equipment`, `EquipmentCategory`, `Personnel`, `ResourceSiteStatus`, and `ThreatSourceSyncState` were added for current C# features. `RolePermission`, `RoleSiteType`, and `UserRole` (composite keys, no navigation properties) implement role-based access; `Role` no longer carries JSON grant columns and `User` no longer carries `Role`. Fiber Incident entities are documented under the `FiberIncident` domain source pages. Property types follow the stored data: SQLite `DATETIME` columns are `DateTime`, JSON columns are `string` (callers serialize them), `BOOLEAN` columns are `bool`, and `FLOAT` columns are `double`. Navigation properties mirror the declared foreign keys.

These files contain no behavior, so they share this page instead of one page each. Mapping lives in [`NocIfcDbContext`](../NocIfcDbContext.md), and constructor defaults in [`EntityDefaults`](../EntityDefaults.md). Column-level meaning is documented in [Database Schema](../../../../../DATABASE_SCHEMA.md).
