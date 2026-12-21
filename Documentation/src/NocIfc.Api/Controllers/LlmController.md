# `NocIfc.Api/Controllers/LlmController.cs`

**Source:** [`src/NocIfc.Api/Controllers/LlmController.cs`](../../../../src/NocIfc.Api/Controllers/LlmController.cs)

## LLM endpoints

Base route `/api/v1/llm`.

- `POST /test-connection` requires `page.admin`, `tab.admin.ai-smtp`, and `settings.ai-smtp.manage`. It passes the selected provider/endpoint/model to `LlmConnectionTestCommands`; response uses provider-safe connection test details.
- `POST /executive-weather-brief` requires Regional Grid page, Executive Dash tab, and `reports.generate`. It rejects missing body/invalid analytics with 422, invokes `ExecutiveWeatherBriefCommands`, and ensures empty output becomes a stable user-facing failure string.
- `POST /forecast-day-brief` uses the same Regional Grid Executive and `reports.generate` grants. It validates the selected date and bounded metric object through `ForecastDayReportData` before the command builds a day-specific prompt; invalid data returns 422.
- `POST /hazard-weather-brief` requires Regional Grid page, Hazard tab, and `reports.generate`. It passes the summary, bounded affected-site records, and total intersection count to `ExecutiveWeatherBriefCommands`; invalid or oversized data returns 422, and an empty current intersection set returns a stable message without calling the LLM.

Provider protocol, endpoint safety, response bounds, and timeouts are implemented in `ProviderAwareLlmClient`; this controller never calls a model endpoint directly. See [LLM API](../../../API.md) and [provider operations](../../../OPERATIONS_REFERENCE.md).
