# `IDangerZoneStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IDangerZoneStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IDangerZoneStore.cs)

## Purpose

Persistence boundary for explicitly authorized administrative cleanup and scheduled SQLite maintenance.

## Contract

Delete/clear methods accept table names only after application-layer allowlist validation. Specialized clear operations cover crime, weather, timeline, and active-alert data. `RunDatabaseMaintenanceAsync` applies retention and SQLite optimization rules at a supplied UTC time.
