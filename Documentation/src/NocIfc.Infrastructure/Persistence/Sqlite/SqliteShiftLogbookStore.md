# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteShiftLogbookStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteShiftLogbookStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteShiftLogbookStore.cs)

## Reads and attribution

Implements `IShiftLogbookStore` for `shift_logs` and `roles`. `GetEntriesAsync` excludes soft-deleted rows and applies optional author-role and half-open created-time filters, newest first. `GetSummaryEntriesAsync` applies role, period, and required date-range filters with a caller limit; optionally excludes generated `End of Day`/`End of Week` rollups to prevent recursive summarization. `GetRoleNamesAsync` returns the role catalog in DB order. `GetUserFullNameAsync` supports authenticated author attribution.

## Writes and soft deletion

`CreateAsync` inserts a row with `is_deleted=0` and returns SQLite's new row ID. `GetByIdAsync` deliberately reads the row regardless of deletion state so restore/delete authorization can inspect its owner/role. `SetDeletedAsync` toggles the boolean and reports whether a row existed; deletion reason is not stored. Ownership, role/date scope, maximum source count, and permissions are enforced by `ShiftLogbookCommands`.

Timestamps are stored as invariant microsecond text and mapped as unspecified `DateTime` values for the application time-zone layer.
