# `ExecutiveWeatherBriefCommands`

**Source:** [`src/NocIfc.Application/Features/Regional/ExecutiveWeatherBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/Regional/ExecutiveWeatherBriefCommands.cs)

## Purpose

Produces weather briefings from bounded Regional Grid analytics using the active LLM provider. The existing executive brief summarizes current exposure; the selected-day command describes supplied NWS/SPC forecast metrics.

## Inputs and validation

`p1AtRisk` is limited to 0–100,000. Analytics must be null/object and no more than 50,000 characters; counts must be integers in range, labels at most 100 characters without line breaks, and district distribution a bounded array/object. `GenerateForecastDayAsync` requires an exact `YYYY-MM-DD` date and delegates the 50,000-character metric object to [`ForecastDayReportData`](ForecastDayReportData.md), which checks priority totals, coverage, selected site-type totals, fixed condition/category labels, hazard/day combinations, probability bounds, and status values before prompt construction. Disabled LLM configuration returns a user-facing disabled message.

## Provider call and fallback

Provider/key/model come from saved AI settings. Context window determines a bounded token ceiling; both prompts treat supplied data as untrusted and request a concise two-paragraph brief at temperature 0.2 with a five-minute timeout. The day-specific prompt compares selected site-type aggregates when supplied, distinguishes unavailable/stale SPC data from an empty site match, explains Day 1–2 significant-event hatching and the combined Day 3 product, and explicitly says SPC probability matches are not facility-specific odds. Failed/empty completion returns a `[WARN]` result instead of saving report content.
