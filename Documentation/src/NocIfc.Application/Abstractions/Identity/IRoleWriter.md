# `IRoleWriter`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IRoleWriter.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IRoleWriter.cs)

## Purpose

Write port for creating and replacing persisted role grant definitions.

## Contract

`CreateAsync` and `UpdateAsync` return `false` for a role-name conflict or missing target, respectively. `DeleteAsync` returns a `RoleDeleteResult` (`Deleted`, `NotFound`, or `InUse` with assigned-user and pending-invitation counts). All receive the actor's user ID for auditing; `UpdateAsync` may throw `LastAdministratorException`. Unknown grants and delegation violations are rejected by `RoleCommands` before the writer is called.
