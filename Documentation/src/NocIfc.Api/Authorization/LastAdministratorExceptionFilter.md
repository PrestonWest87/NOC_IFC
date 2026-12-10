# `NocIfc.Api/Authorization/LastAdministratorExceptionFilter.cs`

**Source:** [`src/NocIfc.Api/Authorization/LastAdministratorExceptionFilter.cs`](../../../../src/NocIfc.Api/Authorization/LastAdministratorExceptionFilter.cs)

## Purpose

Global MVC exception filter (registered in `Program.cs`) that turns [`LastAdministratorException`](../../NocIfc.Application/Abstractions/Identity/LastAdministratorException.md) into `409 {detail, code:"last_administrator"}`. Role edits, role reassignment, and deactivation raise it when no active `system.admin` holder would remain; the store has already rolled back.
