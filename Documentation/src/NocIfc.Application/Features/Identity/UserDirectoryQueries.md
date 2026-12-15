# `UserDirectoryQueries`

**Source:** [`src/NocIfc.Application/Features/Identity/UserDirectoryQueries.cs`](../../../../../src/NocIfc.Application/Features/Identity/UserDirectoryQueries.cs)

## Purpose

Passes the sanitized user directory from `IUserDirectory` to the API layer.

## Contract

`ExecuteAsync` returns all directory rows. Authorization/filtering is enforced by the controller; secret fields are excluded by the domain projection and SQLite query, not by this pass-through query.
