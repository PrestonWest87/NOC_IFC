# `IShiftLogbookStore`

**Source:** [`src/NocIfc.Application/Abstractions/Logbook/IShiftLogbookStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Logbook/IShiftLogbookStore.cs)

## Purpose

Persistence port for shift-log reads, authored entries, and soft-delete state.

## Contract

Reads are bounded by role/date/shift and can exclude generated summaries. Separate methods resolve valid role names and author full name. `CreateAsync` records author, role, period, content, and UTC timestamps; `GetByIdAsync` and `SetDeletedAsync` support ownership-checked review, soft delete, and restore.
