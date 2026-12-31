# `NocIfc.Api/Controllers/Logbook/ShiftLogbookController.cs`

**Source:** [`src/NocIfc.Api/Controllers/Logbook/ShiftLogbookController.cs`](../../../../../src/NocIfc.Api/Controllers/Logbook/ShiftLogbookController.cs)

## Route and grants

Base route `/api/v1/logbook`; class requires Shift Logbook page. Entry list/update accepts either Active Shift or History tab; role catalog is page-only. Create requires Active Shift plus Submit Shift Log. Summary generation requires Active Shift plus Generate Reports.

`GET entries` applies caller/role/date filtering through `ShiftLogbookCommands`. `POST entries` accepts legacy query-bound role/shift/content/custom-date fields and attributes authorship to the authenticated user. `GET roles` returns role names for UI selection.

`POST generate-summary` accepts an optional JSON object for role, period, timeframe label/type, and auto-append. The command bounds source data, generates/falls back safely, and writes the new summary only when requested. Response includes fallback metadata when used.

`PATCH entries/{id}` accepts optional `is_deleted` boolean and performs soft delete/restore. Cross-user mutation requires the command's `logbook.entries.manage`; the controller maps this denial to structured 403. The API does not collect a deletion reason. See [Logbook API](../../../../reference/API.md) and [`ShiftLogbookCommands`](../../../NocIfc.Application/Features/Logbook/ShiftLogbookCommands.md).
