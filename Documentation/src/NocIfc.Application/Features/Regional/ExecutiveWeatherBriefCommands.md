# `ExecutiveWeatherBriefCommands`

**Source:** [`src/NocIfc.Application/Features/Regional/ExecutiveWeatherBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/Regional/ExecutiveWeatherBriefCommands.cs)

## Purpose

Produces weather briefings from bounded Regional Grid analytics using the active LLM provider. The Executive brief keeps current exposure scoped to selected site types and combines it with validated metrics for one selected forecast date, explicitly distinguishing present alerts from forecast conditions. The selected-day command describes supplied NWS/SPC forecast metrics; the Hazard command produces a named, priority-ordered current-exposure brief from [`HazardWeatherBriefReportData`](HazardWeatherBriefReportData.md).

## Inputs and validation

`p1AtRisk` is limited to 0–100,000. Analytics must be null/object and no more than 50,000 characters; counts must be integers in range, labels at most 100 characters without line breaks, and district distribution a bounded array/object. The Executive command accepts an optional exact `YYYY-MM-DD` forecast date/metrics pair and validates it through [`ForecastDayReportData`](ForecastDayReportData.md), which checks priority totals, coverage, selected site-type totals, fixed condition/category labels, hazard/day combinations, probability bounds, and status values. Explicit JSON-null forecast fields are treated as absent; an incomplete non-null pair is rejected. Before the model call, the Executive prompt compacts metrics and reduces the response-token ceiling if needed to fit the configured context. Disabled LLM configuration returns a user-facing disabled message.

`GenerateHazardWeatherBriefAsync` validates and normalizes its summary and site intersections through `HazardWeatherBriefReportData`. The input includes at most 100 current site/hazard rows and an optional selected-day forecast metric object with up to 50 priority-ranked site summaries. Full hazard and forecast counts let the prompt disclose truncation. Site priority is separate from hazard severity, P1 sites are named explicitly, and generating stations/power plants and fiber cabinets/huts are promoted within each priority tier. Forecast metrics include priority and selected-type coverage, precipitation, forecast-text indicators, and available SPC outlook status/matches. The prompt compacts metric detail, lowers the response-token allowance when that creates more input capacity, then progressively trims named site records/conditions to fit the configured context while preserving full-scope counts and selected-type metrics. It distinguishes NWS expected conditions from active alerts, explains forecast coverage and SPC limitations, and can generate a forecast-only brief when no current intersections exist. It returns a deterministic no-data response without an LLM call only when both current intersections and selected-day forecast site coverage are absent.

## Provider call and fallback

Provider/key/model come from saved AI settings. Context window determines bounded input/output budgets; prompts treat supplied data as untrusted and run at temperature 0.2 with a five-minute timeout. Model completion failures return a `[WARN]` result, which the API maps to HTTP 502 instead of a successful report.
