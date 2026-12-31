# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteMaintenanceExpiryStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteMaintenanceExpiryStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteMaintenanceExpiryStore.cs)

## Expiry operation

Implements `IMaintenanceExpiryStore.ClearExpiredAsync(centralToday, nowUtc, cancellationToken)`. Within one transaction it first collects monitored site names currently marked under maintenance whose non-null `maintenance_etr` date is strictly before the supplied Central calendar date. If any match, it clears maintenance flag/ETR/reason, records `System (ETR Expired)` and the supplied UTC modification timestamp, then commits and returns the affected names.

An ETR on the current Central date remains active for the whole date. The adapter does not calculate time zones itself; the application command supplies `centralToday` from its configured `America/Chicago` clock. [Maintenance expiry flow](../../../../reference/ESCALATION.md) documents scheduler timing.
