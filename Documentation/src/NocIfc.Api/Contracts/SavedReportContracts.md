# `NocIfc.Api/Contracts/SavedReportContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/SavedReportContracts.cs`](../../../../src/NocIfc.Api/Contracts/SavedReportContracts.cs)

## Reporting archive DTOs

`SaveReportRequest` defaults title to `Untitled Report`, author to `Unknown`, and content to empty; `SavedReportCommands` validates required content and bounds before persistence. `SavedReportResponse` maps stored ID/title/author/content/creation timestamp. `DailyBriefingResponse` maps report ID/local report date/content/creation time.

These DTOs do not implement shared-library permissions or escaping/rendering; callers apply those policies before returning/broadcasting content. JSON names are stable snake_case.
