# `IUserDirectory`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IUserDirectory.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IUserDirectory.cs)

## Purpose

Provides the sanitized account list used by Users & Roles queries.

## Contract

`GetAllAsync` returns `UserDirectoryEntry` rows, including account/recovery and activity state but excluding password hashes, session tokens, and capability secrets. Filtering and role-aware presentation belong to application queries.
