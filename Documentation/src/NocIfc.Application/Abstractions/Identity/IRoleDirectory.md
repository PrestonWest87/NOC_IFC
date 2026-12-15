# `IRoleDirectory`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IRoleDirectory.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IRoleDirectory.cs)

## Purpose

Read-only role catalog port used by role queries and assignment validation.

## Contract

`GetAllAsync` returns role definitions with their explicit page/action/site-type grant lists. It does not create, update, validate, or authorize a role; those responsibilities belong to `IRoleWriter`, `RoleCommands`, and backend permission filters.
