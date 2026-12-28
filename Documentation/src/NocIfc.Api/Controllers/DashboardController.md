# `NocIfc.Api/Controllers/DashboardController.cs`

**Source:** [`src/NocIfc.Api/Controllers/DashboardController.cs`](../../../../src/NocIfc.Api/Controllers/DashboardController.cs)

## Route and access model

Base route `/api/v1/dashboard`; all actions require Global Dashboards page. Endpoint-specific grants divide Operational, Global Risk, Internal Risk, Unified Brief, and Infrastructure tabs. AI generation actions require Generate Reports, risk snapshot requires Generate Risk Snapshot, Article pin, boost, and BLUF moved to [`ArticleActionsController`](ArticleActionsController.md) under the same paths.

## Read and update surfaces

Reads: operational metrics and their hourly history (`GET /metric-history`, 1-720 hours, 422 outside)/pinned/live articles/hazards; daily threat trends and executive intel; latest Internal assessment/snapshot/history; and saved briefs filtered by the current user's available pages. The executive-intel response includes the calculated Cyber, Physical, and Overall assessments used by the Global Risk view. `GET /briefs` explicitly resolves the authenticated context before calling `DashboardQueries`.

Writes/generation: internal risk snapshot, Unified/Global/Internal asynchronous briefs with process-local generation ID/status routes, pin/score article changes, BLUF generation, rolling SITREP summary, and scoring rationale. Generation endpoints return structured status/error bodies for compatibility; the `DashboardBriefGenerationState` performs long-running work outside the request and its progress routes separately check the relevant tab.

Infrastructure: `GET /infrastructure-stability` returns the 24-hour and daily averages per metric from [`InfrastructureStabilityCommands`](../../NocIfc.Application/Features/Reporting/InfrastructureStabilityCommands.md); `POST /infrastructure-stability/import` (Infrastructure tab + `reports.infrastructure.import`) takes a multipart `.xlsx` of at most 5 MB (request limit 5 MB + 64 KiB) and maps parse errors to 422 `detail`. `POST /infrastructure-stability/brief` (Infrastructure tab + `reports.generate`) returns `{brief}` from [`InfrastructureStabilityBriefCommands`](../../NocIfc.Application/Features/Reporting/InfrastructureStabilityBriefCommands.md): 422 when AI is off or nothing is imported, 502 when the model fails.

Limits and domain rules are delegated to the query/command services; explicit controller checks include nonnegative article ID and bounded request data. The controller does not write database records directly. See [Dashboard API](../../../API.md) and [`DashboardBriefGenerationState`](../Services/DashboardBriefGenerationState.md).
