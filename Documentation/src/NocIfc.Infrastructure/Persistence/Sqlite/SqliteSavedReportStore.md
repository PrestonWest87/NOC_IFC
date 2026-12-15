# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteSavedReportStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSavedReportStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSavedReportStore.cs)

## Contract

Implements `ISavedReportStore` for the shared `saved_reports` library. `GetAllAsync` returns rows newest-created first. `SaveAsync` inserts title, author, content, and supplied UTC creation timestamp; there is no upsert/deduplication. `DeleteAsync` deletes by bound ID and is a no-op when the ID does not exist.

This store does not enforce the Report Builder/Shared Library grants or payload-size limits; `SavedReportCommands` owns those checks and the API converts results to response DTOs. Dates are serialized using invariant microsecond precision.
