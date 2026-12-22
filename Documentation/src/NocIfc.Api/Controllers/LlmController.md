# `NocIfc.Api/Controllers/LlmController.cs`

**Source:** [`src/NocIfc.Api/Controllers/LlmController.cs`](../../../../src/NocIfc.Api/Controllers/LlmController.cs)

## LLM endpoints

Base route `/api/v1/llm`.

- `POST /test-connection` requires `page.admin`, `tab.admin.ai-smtp`, and `settings.ai-smtp.manage`. It passes the selected provider/endpoint/model to `LlmConnectionTestCommands`; response uses provider-safe connection test details.
- `POST /executive-weather-brief` requires Regional Grid page, Executive Dash tab, and `reports.generate`. It accepts current analytics/P1 counts plus an optional validated selected-day forecast date/metrics tuple, invokes `ExecutiveWeatherBriefCommands`, returns 422 for invalid input, and maps failed or output-token-truncated model completions to 502 rather than a successful Markdown brief.
- `POST /forecast-day-brief` uses the same Regional Grid Executive and `reports.generate` grants. It validates the selected date and bounded metric object through `ForecastDayReportData` before the command builds a day-specific prompt; invalid input returns 422 and failed or output-token-truncated model completions return 502.
- `POST /hazard-weather-brief` requires Regional Grid page, Hazard tab, and `reports.generate`. It passes the summary, bounded current intersections, and optional selected-day NWS/SPC metrics plus prioritized forecast-site details to `ExecutiveWeatherBriefCommands`; null/omitted forecast fields are treated as absent, but a partially supplied tuple returns 422. The command targets a concise complete brief and retries once with compact site detail if the provider reports output-token truncation; a failed retry returns 502 without partial text. Prompt detail is compacted to fit the configured context window. It can generate from forecast data when there are no current hazard intersections and returns a stable no-data message only when neither scope has reportable records.

Provider protocol, endpoint safety, response bounds, and timeouts are implemented in `ProviderAwareLlmClient`; this controller never calls a model endpoint directly. See [LLM API](../../../API.md) and [provider operations](../../../OPERATIONS_REFERENCE.md).
