# `NocIfc.Api/Controllers/DashboardController.cs`

**Source:** [`src/NocIfc.Api/Controllers/DashboardController.cs`](../../../../src/NocIfc.Api/Controllers/DashboardController.cs)

## Route and access model

Base route `/api/v1/dashboard`; all actions require Global Dashboards page. Endpoint-specific grants divide Operational, Global Risk, Internal Risk, Unified Brief, and Infrastructure tabs. AI generation actions require Generate Reports, risk snapshot requires Generate Risk Snapshot, Article pin, boost, and BLUF moved to [`ArticleActionsController`](ArticleActionsController.md) under the same paths.

## Read and update surfaces

Reads: operational metrics and their hourly history (`GET /metric-history`, 1-720 hours, 422 outside)/pinned/live articles/hazards; daily threat trends and executive intel; latest Internal assessment/snapshot/history; and saved briefs filtered by the current user's available pages. The executive-intel response includes the calculated Cyber, Physical, and Overall assessments used by the Global Risk view. `GET /briefs` explicitly resolves the authenticated context before calling `DashboardQueries`.

Writes/generation: internal risk snapshot, Unified/Global/Internal/Infrastructure Stability asynchronous briefs with process-local generation ID/status routes, pin/score article changes, BLUF generation, rolling SITREP summary, and scoring rationale. `DashboardBriefGenerationState` performs long-running work outside the request; progress routes separately check the relevant tab. Infrastructure Stability results are additionally bound to the starting user and current access scope.

Infrastructure endpoints:

- `GET /infrastructure-stability` returns 24-hour and daily averages, device counts, and lowest-availability devices for each metric. [`InfrastructureStabilityCommands`](../../NocIfc.Application/Features/Reporting/InfrastructureStabilityCommands.md) provides the data.
- `POST /infrastructure-stability/import` requires the Infrastructure tab and `reports.infrastructure.import`. It accepts a multipart `.xlsx` file up to 20 MB. The request limit is 20 MB + 64 KiB. Parse errors return 422 `detail`.
- `POST /infrastructure-stability/brief` requires the Infrastructure tab and `reports.generate`. It starts [`InfrastructureStabilityBriefCommands`](../../NocIfc.Application/Features/Reporting/InfrastructureStabilityBriefCommands.md) and returns a process-local generation ID.
- `GET /infrastructure-stability/brief-status` requires the Infrastructure tab. It returns progress stages, counts, token usage, and the final `{brief, generated_at}`.

The brief uses the caller's current `InfrastructureContextScope`. The scope includes the AIOps board, Fiber Incident Console, Regional Grid weather alerts, Operational Email, shift-log history and roles, and site types. Administrators can see every site type. The API hides status if the owner or access scope no longer matches. The brief is not saved.

- `GET /infrastructure-changes` reads the Helix change calendar.
- `POST /infrastructure-changes/import` requires the Infrastructure tab and `reports.infrastructure.import`. It accepts a multipart `.csv` file up to 2 MB. The request limit is 2 MB + 64 KiB. The endpoint replaces the calendar through [`ChangeRequestCommands`](../../NocIfc.Application/Features/Reporting/ChangeRequestCommands.md). Parse errors return 422 `detail`.
- `GET /infrastructure-mops` requires the Infrastructure tab.
- `POST /infrastructure-mops` requires the Infrastructure tab and `reports.infrastructure.import`. It accepts an `InfrastructureMopRequest` JSON body with optional `source_email_id`. It returns 201 on success, 422 `detail` for invalid fields, or 409 if that email already produced a MOP. The caller's username is stored as `created_by`.
- `GET /infrastructure-mops/suggestions` requires the Infrastructure tab, `reports.infrastructure.import`, and the Operational Email page. It returns drafts from recent Fiber Maintenance Notifications.
- `DELETE /infrastructure-mops/{id}` returns 204 or 404.

The MOP endpoints use [`IntrusiveMopCommands`](../../NocIfc.Application/Features/Reporting/IntrusiveMopCommands.md). Writes require `reports.infrastructure.import`.

Limits and domain rules are delegated to the query/command services; explicit controller checks include nonnegative article ID and bounded request data. The controller does not write database records directly. See [Dashboard API](../../../reference/API.md) and [`DashboardBriefGenerationState`](../Services/DashboardBriefGenerationState.md).
