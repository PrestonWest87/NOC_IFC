# `IFacilityDirectoryStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IFacilityDirectoryStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IFacilityDirectoryStore.cs)

## Purpose

Persistence port for monitored locations and their one-to-many site contacts.

## Contract

The store separates scoped and administrator location reads, contact read/replace, CSV/import replacement, and direct location edits. Validation/preservation rules live in `FacilityDirectoryCommands`; returned `null` contact lists represent a missing location.
