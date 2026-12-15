# `RoleAccessPolicy`

**Source:** [`src/NocIfc.Application/Features/Identity/RoleAccessPolicy.cs`](../../../../../src/NocIfc.Application/Features/Identity/RoleAccessPolicy.cs)

## Purpose

Centralizes built-in administrator-name detection and roles considered elevated for delegated user management.

## Contract

`IsAdministratorRole` recognizes `admin` and `administrator`, case-insensitively. `IsElevatedRole` returns true when a role grants user management, role management, password-recovery review, or recovery-email approval. Callers use these rules to prevent delegated assignment/management of administrator or user-administrator roles.
