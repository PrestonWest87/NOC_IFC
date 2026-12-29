# `IntrusiveMopCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/IntrusiveMopCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/IntrusiveMopCommands.cs)

Validates and stores the Intrusive MOPs for the Infrastructure tab and its brief, and drafts suggestions from Fiber Maintenance Notification emails.

- `AddAsync(workOrders, summary, level, date, description, createdBy, nowUtc, ct, sourceEmailId?)`: trims every field; work orders (at most 500 characters), summary (1,000), and description (4,000) are required; `level` must be `Low`, `Medium`, or `High` (case-insensitive, stored capitalized); `date` must be `YYYY-MM-DD` between 2000 and 2100. Invalid input throws `ArgumentException` with an operator-facing message; a second MOP from the same `sourceEmailId` throws `InvalidOperationException` (from the store).
- `SuggestFromFiberMaintenanceAsync(nowUtc)`: reads `IIntrusiveMopStore.GetFiberMaintenanceSourcesAsync` (created in the last `SuggestionLookbackDays`, 60) and drafts each with the public `Suggest(source)`: work orders from `reference`, summary from `ticket_title` (else `work_scope`, else the subject), level from `impact` (Risk; `None` reads as Low, anything else unrecognized is null), date from the wall date of `start_time` as the composer stores it (`MM/dd/yy hh:mm AM/PM`, optional zone label; else the Central date of the scheduled send), and a description of `work_scope`, the window, `disruption`, `mop_type`, and `expected_impact`. Contacts and circuit lists are never copied. Drafts whose date is more than `SuggestionStaleDays` (7) before today (Central) are dropped; at most `MaxSuggestions` (20).
- `ListAsync(fromDate)`: at most `ListLimit` (500), newest date first. `DeleteAsync(id)`: false when missing.

Used by `DashboardController` (`/dashboard/infrastructure-mops`) and [`InfrastructureStabilityBriefCommands`](InfrastructureStabilityBriefCommands.md).
