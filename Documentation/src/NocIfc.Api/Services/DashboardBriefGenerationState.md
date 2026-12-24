# `NocIfc.Api/Services/DashboardBriefGenerationState.cs`

**Source:** [`src/NocIfc.Api/Services/DashboardBriefGenerationState.cs`](../../../../src/NocIfc.Api/Services/DashboardBriefGenerationState.cs)

## Background generation tracker

This singleton starts Unified, Global, and Internal Dashboard brief generation, the Resource Allocation readiness brief ([`ReadinessBriefCommands`](../../NocIfc.Application/Features/Resources/ReadinessBriefCommands.md)), and per-incident fiber briefs ([`FiberIncidentBriefCommands`](../../NocIfc.Application/Features/FiberIncidents/FiberIncidentBriefCommands.md)) outside the request thread. `StartUnified`, `StartGlobal`, `StartInternal`, `StartReadiness`, and `StartFiberIncident(incidentId)` create a GUID and initial progress record, acquire the restore background-writer gate, then launch the matching scoped application command on `Task.Run`. A repeated start for the same brief kind (or the same fiber incident) while it is active returns the active generation ID instead of starting duplicate work. The Fiber Incident controller calls the generation trigger after closure commits; the returned GUID is included in the close response so the closing browser can reconnect to progress from History. If restore is active, the GUID still returns with an immediate error progress record and no task starts.

Progress callbacks replace the dictionary value with the command's current `BriefGenerationProgress`; `GetProgress` returns the current process-local value or `null`. Failed `BriefGenerationResult` is translated to error state, and thrown exceptions are logged with generation ID/kind but returned as a generic safe failure message. The restore writer count is released in `finally` for every started task.

Progress is not persisted, has no expiry/cleanup in this class, and is lost on API restart. The browser's polling/session storage must reconnect using the generation ID while this API process remains alive. The state holder does not authorize requests; controllers enforce page/tab/action grants on both start and poll routes.
