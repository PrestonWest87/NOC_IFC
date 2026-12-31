# `NocIfc.Api/Controllers/LlmController.cs`

**Source:** [`src/NocIfc.Api/Controllers/LlmController.cs`](../../../../src/NocIfc.Api/Controllers/LlmController.cs)

## LLM endpoints

Base route `/api/v1/llm`.

- `POST /test-connection` requires `page.admin`, `tab.admin.ai-smtp`, and `settings.ai-smtp.manage`. It passes the selected provider/endpoint/model to `LlmConnectionTestCommands`; response uses provider-safe connection test details.
- `POST /executive-weather-brief` requires Regional Grid page access, the Executive Dash tab, and `reports.generate`. It accepts aggregate current analytics and P1 counts. It may also accept a validated selected-day forecast date/metrics tuple. Invalid input returns 422.

  `ExecutiveWeatherBriefCommands` builds the report from aggregate, plain-language evidence. The prompt excludes facility names, districts, and per-type breakdowns. It keeps current exposure separate from the selected-date forecast and wraps evidence in typed untrusted-data blocks. The saved Regional Grid reasoning override applies.

  The command starts with the provider's maximum output allowance. It may lower the initial allowance to fit the bounded input. If the provider returns an empty output-limit response, the command retries once with a larger allowance based on remaining context. The provider and context limits are the only output ceilings. Provider errors and empty output after retry return 502. Nonempty output stopped at the token limit is returned with a warning that it may be incomplete.
- `POST /forecast-day-brief` uses the same Regional Grid Executive and `reports.generate` grants. It validates the selected date and bounded metric object through `ForecastDayReportData` before the command builds a day-specific prompt and wraps its JSON as untrusted evidence; invalid input returns 422. The saved Regional Grid reasoning override applies. The request uses the provider's maximum output, bounded by the actual prompt's remaining context; the shared adapter stitches continuations, and any unresolved nonempty truncation is returned with an explicit partial-brief warning. Provider errors and remaining empty output return 502.
- `POST /hazard-weather-brief` requires Regional Grid page, Hazard tab, and `reports.generate`. It validates selected types, up to 100 current intersections, and the optional selected-day forecast tuple; invalid/partial tuples return 422. Validated records are wrapped as untrusted evidence and prompt detail is compacted to fit context. The saved Regional Grid reasoning override applies. The request uses the model's maximum output (16,384-token fallback) bounded by remaining context; on output truncation, it retries with compact site/type detail using that same provider maximum within the now-larger context allowance. Remaining partial text is labeled, while provider errors or empty output map to 502. Forecast-only briefs are allowed; no intersections and no forecast sites returns stable no-data without an LLM call.
