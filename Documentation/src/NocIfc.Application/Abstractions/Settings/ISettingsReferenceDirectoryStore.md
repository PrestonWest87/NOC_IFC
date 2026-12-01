# `ISettingsReferenceDirectoryStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/ISettingsReferenceDirectoryStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/ISettingsReferenceDirectoryStore.cs)

## Purpose

Persistence port for the Fiber contact, ONPAGE contact, and Network Order/Circuit reference directories.

## Contract

Each directory has a read operation and a full ordered replacement operation. Replacement receives the acting user ID for audit attribution; validation, reciprocal association rules, and CSV merge behavior live in `SettingsReferenceDirectoryCommands`.
