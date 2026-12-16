# `NocIfc.Infrastructure/Persistence/EntityFramework/Entities/`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/`](../../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/)

One plain entity class per EF-mapped application table. The first 45 were scaffolded from the Alembic `20261125_0025` schema; later models add Resource Allocation, dashboard metrics, article/source scoring and source sync, role assignments, GIS settings, and Fiber Incident state. `RolePermission`, `RoleSiteType`, and `UserRole` implement RBAC; legacy JSON grant columns and `User.Role` are removed. Fiber Incident rows include route/crew/timeline snapshots, company-scoped communications/deliveries, and KMZ artifacts. Property types follow the stored data: SQLite `DATETIME` columns are `DateTime`, JSON columns are `string` (callers serialize them), `BOOLEAN` columns are `bool`, `FLOAT` columns are `double`, and KMZ `BLOB` content is `byte[]`. Navigation properties mirror the declared foreign keys.

These files contain no behavior, so they share this page instead of one page each. Mapping lives in [`NocIfcDbContext`](../NocIfcDbContext.md), and constructor defaults in [`EntityDefaults`](../EntityDefaults.md). Column-level meaning is documented in [Database Schema](../../../../../DATABASE_SCHEMA.md).
