# `SqliteIntrusiveMopStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteIntrusiveMopStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteIntrusiveMopStore.cs)

SQLite implementation of [`IIntrusiveMopStore`](../../../NocIfc.Application/Abstractions/Reporting/IIntrusiveMopStore.md) over `infrastructure_mops` ([schema](../../../../reference/DATABASE_SCHEMA.md)). `mop_date` is stored as `yyyy-MM-dd` text, so date filters and ordering compare strings; `created_at` uses the storage date format (UTC). Inserts return the new id with `RETURNING id`; a unique-constraint failure on `source_email_id` becomes `InvalidOperationException`. Suggestion sources read `operational_emails` (first non-copy message per `group_id`, excluding ids already in `infrastructure_mops.source_email_id`) and keep only string values from `fields_json`; malformed JSON yields no fields.
