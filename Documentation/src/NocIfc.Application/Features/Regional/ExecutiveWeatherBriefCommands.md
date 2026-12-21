# `ExecutiveWeatherBriefCommands`

**Source:** [`src/NocIfc.Application/Features/Regional/ExecutiveWeatherBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/Regional/ExecutiveWeatherBriefCommands.cs)

## Purpose

Produces weather briefings from bounded Regional Grid analytics using the active LLM provider. The existing executive brief summarizes current exposure; the selected-day command describes supplied NWS/SPC forecast metrics; the Hazard command produces a named, priority-ordered current-exposure brief from [`HazardWeatherBriefReportData`](HazardWeatherBriefReportData.md).

## Inputs and validation

`p1AtRisk` is limited to 0–100,000. Analytics must be null/object and no more than 50,000 characters; counts must be integers in range, labels at most 100 characters without line breaks, and district distribution a bounded array/object. `GenerateForecastDayAsync` requires an exact `YYYY-MM-DD` date and delegates the 50,000-character metric object to [`ForecastDayReportData`](ForecastDayReportData.md), which checks priority totals, coverage, selected site-type totals, fixed condition/category labels, hazard/day combinations, probability bounds, and status values before prompt construction. Disabled LLM configuration returns a user-facing disabled message.

`GenerateHazardWeatherBriefAsync` validates and normalizes its summary and site intersections through `HazardWeatherBriefReportData`. The input includes at most 100 site/hazard rows; the supplied full intersection count lets the prompt disclose truncated detail. Site priority is separate from hazard severity, P1 sites are named explicitly, and generating stations/power plants and fiber cabinets/huts are promoted within each priority tier. An empty current intersection set returns a deterministic no-data response without an LLM call.

## Provider call and fallback

Provider/key/model come from saved AI settings. Context window determines a bounded token ceiling; prompts treat supplied data as untrusted and run at temperature 0.2 with a five-minute timeout. The day-specific prompt requests a detailed Markdown brief with an executive assessment, per-selected-type analysis, coverage/precipitation/condition mentions, SPC context, and data-confidence notes. When type breakdowns are supplied, they define the reporting scope; otherwise the aggregate covers all authorized site types. The prompt excludes temperature, distinguishes unavailable/stale SPC data from an empty site match, explains Day 1–2 significant-event hatching and the combined Day 3 product, and says SPC probability matches are not facility-specific odds. The Hazard prompt names P1 and critical site types, explains NWS/SPC/fire/earthquake interpretation where present, preserves source timestamps, and warns that geometry overlap is not proof of damage or site-specific probability. Failed/empty completion returns a `[WARN]` result instead of saving report content.
