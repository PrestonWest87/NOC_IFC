# `NocIfc.Api/Controllers/LlmController.cs`

**Source:** [`src/NocIfc.Api/Controllers/LlmController.cs`](../../../../src/NocIfc.Api/Controllers/LlmController.cs)

## LLM endpoints

Base route `/api/v1/llm`.

- `POST /test-connection` requires `page.admin`, `tab.admin.ai-smtp`, and `settings.ai-smtp.manage`. It passes the selected provider/endpoint/model to `LlmConnectionTestCommands`; response uses provider-safe connection test details.
- `POST /executive-weather-brief` requires Regional Grid page, Executive Dash tab, and `reports.generate`. It accepts current analytics/P1 counts plus an optional validated selected-day forecast date/metrics tuple, invokes `ExecutiveWeatherBriefCommands`, and returns 422 for invalid input. A blank token-limited response gets one retry with a context-bounded larger output allowance (capped at 16,384 tokens). Provider errors and remaining empty output map to 502; nonempty output stopped at the token limit is returned with an explicit partial-brief warning.
- `POST /forecast-day-brief` uses the same Regional Grid Executive and `reports.generate` grants. It validates the selected date and bounded metric object through `ForecastDayReportData` before the command builds a day-specific prompt; invalid input returns 422. A blank token-limited response gets one retry with a context-bounded larger output allowance (capped at 16,384 tokens). Provider errors and remaining empty output return 502; nonempty output stopped at the token limit is returned with an explicit partial-brief warning.
- `POST /hazard-weather-brief` requires Regional Grid page, Hazard tab, and `reports.generate`. It passes the summary, bounded current intersections, and optional selected-day NWS/SPC metrics plus prioritized forecast-site details to `ExecutiveWeatherBriefCommands`; null/omitted forecast fields are treated as absent, but a partially supplied tuple returns 422. The command targets a concise complete brief and retries once with compact site detail if the provider reports output-token truncation. If that compact retry is blank at the token limit, it makes one final context-bounded larger-output retry (capped at 16,384 tokens); nonempty truncated text is returned as a clearly labeled partial brief. Provider errors and remaining empty output return 502. Prompt detail is compacted to fit the configured context window. It can generate from forecast data when there are no current hazard intersections and returns a stable no-data message only when neither scope has reportable records.

Provider protocol, endpoint safety, response bounds, and timeouts are implemented in `ProviderAwareLlmClient`; this controller never calls a model endpoint directly. See [LLM API](../../../API.md) and [provider operations](../../../OPERATIONS_REFERENCE.md).
