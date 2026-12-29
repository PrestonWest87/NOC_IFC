# `IChangeRequestStore`

**Source:** [`src/NocIfc.Application/Abstractions/Reporting/IChangeRequestStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Reporting/IChangeRequestStore.cs)

Port for the imported Helix change calendar. `ReplaceAsync(changes, importedAtUtc)` replaces every stored change in one transaction. `GetAsync()` returns the changes in import order and the import time (null when nothing is stored). Implemented by [`SqliteChangeRequestStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteChangeRequestStore.md).
