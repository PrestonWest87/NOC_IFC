# `NocIfc.Api/Controllers/ReportingController.cs`

**Source:** [`src/NocIfc.Api/Controllers/ReportingController.cs`](../../../../src/NocIfc.Api/Controllers/ReportingController.cs)

## Route and report grants

Base `/api/v1/reporting`; class requires Reporting & Briefings page. Daily Fusion, Report Builder, Shared Library, and broadcast actions are separately tab/action-gated.

## Operations

- `GET executive-intel` and `GET daily-briefings`: Daily Fusion read/report archive.
- `POST generate-daily`: Daily Fusion + Generate Reports; returns generated content/date or a failure status body.
- `POST broadcast`: Daily Fusion + Dispatch Exec Report.
- `POST broadcast-custom`: Report Builder + Dispatch Exec Report.
- `POST search-articles`: Report Builder search; title target <=500 characters, lookback 1–30 days, quoted-term parser, safe no-target/error payloads.
- `POST generate-custom`: Report Builder + Generate Reports; supports selected article IDs or target search, with target/objective/analyst/date/ID count bounds; returns process-local generation ID.
- `GET generate-custom-status`: Report Builder; polls progress and consumes final result once through `CustomReportGenerationState`.
- `GET saved-reports`, `POST save-report`, `DELETE saved-reports/{id}`: shared library; saves/deletes require Manage Report Library (`reports.library.manage`).

This controller maps body/range failures to 422 and uses application commands for LLM, persistence, HTML/email, and content bounds. Search parse errors preserve the legacy `{status:"error", articles:[]}` shape. See [Reporting API](../../../reference/API.md), [`CustomReportGenerationState`](../Services/CustomReportGenerationState.md), and [`DailyFusionCommands`](../../NocIfc.Application/Features/Reporting/DailyFusionCommands.md).
