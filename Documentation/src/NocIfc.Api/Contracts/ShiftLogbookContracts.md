# `NocIfc.Api/Contracts/ShiftLogbookContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/ShiftLogbookContracts.cs`](../../../../src/NocIfc.Api/Contracts/ShiftLogbookContracts.cs)

## Response types

`ShiftLogEntryResponse` maps entry ID, analyst, author role, shift date/period, content, created time, and `is_deleted`; this preserves soft-delete state in history responses. `ShiftLogbookRoleResponse` returns the role name used by UI filters. Request inputs are query/body fields on `ShiftLogbookController` rather than a separate request class in this file.

Mapping is direct from `ShiftLogEntry`; role/date/site/user scope and mutation ownership are enforced in `ShiftLogbookCommands`. No deletion-reason field exists in this contract or persisted schema.
