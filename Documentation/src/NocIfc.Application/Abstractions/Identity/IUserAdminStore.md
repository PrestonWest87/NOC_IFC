# `IUserAdminStore`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IUserAdminStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IUserAdminStore.cs)

## Purpose

Persistence port for administrator-managed accounts and registration invitations. `UserAdminCommands` applies the actor/target policy before calling these methods.

## Contract

- `FindTargetAsync` loads only the target facts required for management rules.
- Role, active state, identity fields, account type, and sessions are changed through explicit methods that receive the actor ID.
- `AdministratorResetAsync` accepts a password hash, actor, and timestamp; password hashing remains in the application/service boundary.
- Display-account creation and registration-invite creation return status enums rather than conflating uniqueness/role conflicts with database failures.
- Invite listing is time-aware; revocation records actor/time. `GetPublicAppUrlAsync` reads the persisted link base used by invitations/recovery email.
