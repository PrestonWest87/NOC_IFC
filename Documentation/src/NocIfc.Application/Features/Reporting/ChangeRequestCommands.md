# `ChangeRequestCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/ChangeRequestCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/ChangeRequestCommands.cs)

## Purpose

Imports the Helix change calendar for the Global Dashboards Infrastructure tab and reads it back for the tab and the [infrastructure brief](InfrastructureStabilityBriefCommands.md).

## Contract

- `ImportAsync(stream, nowUtc)` decodes the file as UTF-8 (invalid bytes throw `ArgumentException`), parses it with [`HelixChangeCalendarCsv`](HelixChangeCalendarCsv.md) in Central time (Helix is assumed to export the exporting user's Central wall time), and replaces the stored calendar with `importedAt = nowUtc`. Nothing is written if parsing fails. Returns the number of changes.
- `GetAsync()` returns the stored changes, highest risk level first, then by Display ID, and the import time (null before the first import).

Storage is [`IChangeRequestStore`](../../Abstractions/Reporting/IChangeRequestStore.md), implemented by [`SqliteChangeRequestStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteChangeRequestStore.md).
