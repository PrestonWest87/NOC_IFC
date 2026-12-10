# `NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs)

## Purpose

The EF Core context for the shared SQLite database: one `DbSet` per application table (50, including `RolePermissions`, `RoleSiteTypes`, and `UserRoles`) and the table, column, index, and relationship mapping. It was scaffolded from the Alembic `20261125_0025` schema and is now maintained by hand alongside migrations. Scaffolding it again would overwrite those edits.

Behavior corrections that make EF match the existing data live in the partial class [`NocIfcDbContext.SqlAlchemyCompatibility.cs`](NocIfcDbContext.SqlAlchemyCompatibility.md). Entity classes are under [`Entities/`](Entities/README.md), and migrations under [`Migrations/`](Migrations/README.md).

## Adding or changing schema

1. Edit the entity class and its mapping here (or add a new entity).
2. Run `dotnet ef migrations add <Name> --project src/NocIfc.Infrastructure --startup-project src/NocIfc.Infrastructure --output-dir Persistence/EntityFramework/Migrations`.
3. Review the generated SQL. SQLite rebuilds a table for most column changes, so check large tables and foreign keys.
4. If the column needs an application-side default, add it to `contracts/column_defaults.json` (or to [`EntityDefaults.cs`](EntityDefaults.md) for a non-nullable value column whose default is not 0/false).

The existing raw-SQL stores under `Persistence/Sqlite/` still read and write the same tables. Keep their SQL in step with any schema change until they move to EF.
