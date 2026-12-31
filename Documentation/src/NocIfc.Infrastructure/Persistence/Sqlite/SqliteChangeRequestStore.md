# `SqliteChangeRequestStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteChangeRequestStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteChangeRequestStore.cs)

SQLite implementation of [`IChangeRequestStore`](../../../NocIfc.Application/Abstractions/Reporting/IChangeRequestStore.md) over `infrastructure_change_requests` ([schema](../../../../reference/DATABASE_SCHEMA.md)). `ReplaceAsync` deletes every row and inserts the new calendar with one prepared statement inside a single transaction, writing `start_at`, `end_at` (null when absent), and `imported_at` in the storage date format (`yyyy-MM-dd HH:mm:ss.ffffff`, UTC). `GetAsync` reads rows by `id` (file order) and takes the import time from the first row.
