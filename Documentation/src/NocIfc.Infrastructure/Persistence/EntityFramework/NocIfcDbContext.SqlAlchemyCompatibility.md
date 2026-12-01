# `NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.SqlAlchemyCompatibility.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.SqlAlchemyCompatibility.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.SqlAlchemyCompatibility.cs)

## Purpose

Hand-written partial of [`NocIfcDbContext`](NocIfcDbContext.md). It keeps EF reads, writes, and generated DDL compatible with the data SQLAlchemy wrote before the EF cut-over.

| Concern | Behavior |
|---|---|
| `Create(path, mode)` | Builds a context with `Pooling=False`, so restore can swap the database file without a pooled connection holding the old one open. |
| Dates | Every `DateTime` is stored as `yyyy-MM-dd HH:mm:ss.ffffff` text and read as UTC. EF's default trims trailing zeros, which changes text ordering in SQL comparisons. |
| Integer keys | Single-column integer keys are SQLite rowid aliases and are generated on insert. The scaffolder had marked them never-generated. |
| Inline unique constraints | `operational_email_signatures.name` and `operational_email_templates.template_key` are mapped as alternate keys, matching Alembic's inline `UNIQUE` constraints. |
| Foreign-key indexes | EF's automatic foreign-key indexes are disabled; only the indexes the schema declares exist. |
| `DEFAULT 0` columns | Seven `server_default=text("0")` columns keep their DDL default, but EF always sends the value. |
| App-side defaults | On save, `contracts/column_defaults.json` supplies insert defaults for unset (null, or `DateTime` default) values and on-update timestamps when that column was not changed. |

## Default semantics

SQLAlchemy applied a default only when the attribute was never assigned. EF applies a contract default when the value is null, so an explicit null on a column that has a default becomes the default. Non-nullable bool/int columns whose default is not 0/false get their default from constructors in [`EntityDefaults.cs`](EntityDefaults.md), so an explicit false/0 still wins.

Tests: `qa/NocIfc.Application.Tests/EntityFrameworkWriteCompatibilityTests.cs`.
