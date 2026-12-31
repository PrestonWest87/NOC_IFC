# `IIntrusiveMopStore`

**Source:** [`src/NocIfc.Application/Abstractions/Reporting/IIntrusiveMopStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Reporting/IIntrusiveMopStore.cs)

This port manages Intrusive MOP records:

- `AddAsync(mop)` saves a MOP and returns it with its new ID. It throws `InvalidOperationException` if another MOP has the same `SourceEmailId`.
- `DeleteAsync(id)` returns `false` when the MOP does not exist.
- `ListAsync(fromDate, limit)` returns MOPs dated on or after `fromDate`, newest first. A null date includes all records.
- `GetFiberMaintenanceSourcesAsync(sinceUtc, limit)` returns `MopSuggestionSource` records for qualifying `fiber_maintenance_notice` messages created since `sinceUtc`.

The suggestion records include email ID, status, subject, string composer fields, and sent/scheduled times. Results include sent, partial, processing, or scheduled messages; there is one result per fan-out group, not per BCC copy. Messages that already have a MOP are excluded. Results are newest first.

[`SqliteIntrusiveMopStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteIntrusiveMopStore.md) implements this port.
