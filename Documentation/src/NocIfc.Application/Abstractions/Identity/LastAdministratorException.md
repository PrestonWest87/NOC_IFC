# `LastAdministratorException`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/LastAdministratorException.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/LastAdministratorException.cs)

## Purpose

Raised by identity stores inside their write transaction when a change would leave no active user holding `system.admin` (FR-006). The transaction is not committed. The API maps it to 409 through [`LastAdministratorExceptionFilter`](../../../NocIfc.Api/Authorization/LastAdministratorExceptionFilter.md).
