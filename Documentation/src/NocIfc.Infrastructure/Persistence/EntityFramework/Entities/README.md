# `NocIfc.Infrastructure/Persistence/EntityFramework/Entities/`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/`](../../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/)

This folder has one plain entity class for each EF-mapped application table.

The first 45 entity classes were scaffolded from the Alembic `20261125_0025` schema. Later entities cover:

- Resource Allocation and dashboard metrics;
- Infrastructure stability samples/devices (`InfrastructureStability`, `InfrastructureStabilityDevice`);
- article/source scoring and source sync;
- role assignments, GIS, and branding;
- shared and per-brief LLM reasoning settings;
- Fiber Incident state.

`RolePermission`, `RoleSiteType`, and `UserRole` implement RBAC. Legacy JSON grant columns and `User.Role` have been removed.

Fiber Incident entities include route/span snapshots, [`FiberIncidentCompany`](../../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/FiberIncidentCompany.cs), [`FiberIncidentCrewType`](../../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/FiberIncidentCrewType.cs) (with optional lead-contact fields), and [`FiberIncidentCrewGroup`](../../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/FiberIncidentCrewGroup.cs). They also include timeline entries, company-scoped communications/deliveries, and KMZ artifacts.

EF retains the original individual-crew entities because their tables belong to a released migration. Current application stores do not use them.

Property types follow stored data: SQLite `DATETIME` uses `DateTime`, JSON uses `string` (callers serialize it), `BOOLEAN` uses `bool`, `FLOAT` uses `double`, and KMZ `BLOB` content uses `byte[]`. Navigation properties mirror declared foreign keys.

These files contain no behavior, so they share this page instead of one page each. Mapping lives in [`NocIfcDbContext`](../NocIfcDbContext.md), and constructor defaults in [`EntityDefaults`](../EntityDefaults.md). Column-level meaning is documented in [Database Schema](../../../../../reference/DATABASE_SCHEMA.md).
