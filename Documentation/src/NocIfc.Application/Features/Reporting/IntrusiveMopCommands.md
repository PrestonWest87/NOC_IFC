# `IntrusiveMopCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/IntrusiveMopCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/IntrusiveMopCommands.cs)

Validates and stores the Intrusive MOPs for the Infrastructure tab and its brief, and drafts suggestions from Fiber Maintenance Notification emails.

- `AddAsync(workOrders, summary, level, date, description, createdBy, nowUtc, ct, sourceEmailId?)`: trims every field; work orders (at most 500 characters), summary (1,000), and description (4,000) are required; `level` must be `Low`, `Medium`, or `High` (case-insensitive, stored capitalized); `date` must be `YYYY-MM-DD` between 2000 and 2100. Invalid input throws `ArgumentException` with an operator-facing message; a second MOP from the same `sourceEmailId` throws `InvalidOperationException` (from the store).
- `SuggestFromFiberMaintenanceAsync(nowUtc)` reads `IIntrusiveMopStore.GetFiberMaintenanceSourcesAsync` for messages created in the last `SuggestionLookbackDays` (60). It drafts each source with the public `Suggest(source)` method.

  The draft uses:
  - work orders from `reference`;
  - summary from `ticket_title`, or `work_scope`, or the subject, in that order;
  - level from `impact` (Risk): `None` becomes Low; an unrecognized value becomes null;
  - the wall date of `start_time`, in the composer's `MM/dd/yy hh:mm AM/PM` format with an optional zone label. If no start time exists, it uses the scheduled-send date in Central time;
  - a description built from `work_scope`, the window, `disruption`, `mop_type`, and `expected_impact`.

  The draft never copies contacts or circuit lists. The command drops drafts dated more than `SuggestionStaleDays` (7) days before today in Central time. It returns at most `MaxSuggestions` (20).
- `ListAsync(fromDate)`: at most `ListLimit` (500), newest date first. `DeleteAsync(id)`: false when missing.

Used by `DashboardController` (`/dashboard/infrastructure-mops`) and [`InfrastructureStabilityBriefCommands`](InfrastructureStabilityBriefCommands.md).
