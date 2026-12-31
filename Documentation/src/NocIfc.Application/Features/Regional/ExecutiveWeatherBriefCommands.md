# `ExecutiveWeatherBriefCommands`

**Source:** [`src/NocIfc.Application/Features/Regional/ExecutiveWeatherBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/Regional/ExecutiveWeatherBriefCommands.cs)

## Purpose

Produces executive weather reports from bounded Regional Grid analytics using the active LLM provider. The Executive report combines aggregate current exposure with validated metrics for one selected forecast date and keeps present-time status separate from forecast conditions. It sends no facility names, district labels, or facility-type breakdowns to the model. Its structured, reader-centered writing guidance follows the principles in [ISO 24495-1:2023](https://www.iso.org/standard/78907.html) while retaining material aggregate detail. The selected-day command describes supplied NWS/SPC forecast metrics; the Hazard command produces a named, priority-ordered current-exposure brief from [`HazardWeatherBriefReportData`](HazardWeatherBriefReportData.md).

## Inputs and validation

`p1AtRisk` must be between 0 and 100,000. Analytics must be `null` or an object no larger than 50,000 characters. Used counts must be in range. Labels can be at most 100 characters and cannot contain line breaks. National Weather Service alert counts come from a bounded aggregate distribution. The Executive report does not use district distributions.

The Executive command may receive an exact `YYYY-MM-DD` forecast date/metrics pair. It validates the pair through [`ForecastDayReportData`](ForecastDayReportData.md). Validation checks priority totals, coverage, optional site-type totals, fixed condition/category labels, hazard/day combinations, probability bounds, and status values.

Explicit JSON-null forecast fields count as absent. The command rejects an incomplete, non-null pair.

Before calling the model, the Executive prompt compacts metrics into readable aggregate evidence. It budgets for discovered model limits using the selected model's offline tokenizer. When metadata is unavailable, the fallback is 245,760 input and 16,384 output tokens. Current analytics and selected-day metrics are enclosed in typed untrusted-data markers. The Executive evidence omits site labels. Disabled LLM configuration returns a user-facing disabled message.

`GenerateHazardWeatherBriefAsync` validates and normalizes the summary, selected site-type scope, per-type counts, and site intersections through `HazardWeatherBriefReportData`.

Its input includes up to 100 current site/hazard rows. It may also include a selected-day forecast metric object with up to 50 priority-ranked site summaries. Full hazard, type-breakdown, and forecast counts let the prompt disclose truncation.

Site priority is separate from hazard severity. P1 sites are named explicitly. Generating stations/power plants and fiber cabinets/huts are promoted within each priority tier. Forecast metrics include priority and selected-type coverage, precipitation, forecast-text indicators, and available SPC outlook status/matches.

The initial prompt includes up to 12 current intersections, eight forecast-site examples, and 20 current type summaries. It requests a complete four-section brief and evidence-based guidance for before, during, immediately after, and the hours following an event.

The call requests the provider's maximum output, subject to prompt/context safety. When model metadata is unavailable, the fallback is 245,760 input and 16,384 output tokens. If output is truncated, the command retries with compact site/type detail: up to three examples of each site kind and eight type summaries. It uses the same provider maximum, bounded by the larger remaining context. The adapter stitches output-limit continuations. Any remaining nonempty partial text is labeled. Provider errors or empty output return a failure.

The saved Regional Grid weather reasoning override applies to Executive, selected-day, and Hazard narratives. A null value inherits the shared mode.

The command distinguishes expected NWS conditions from active alerts. It explains forecast coverage and SPC limitations. It can generate a forecast-only brief when there are no current intersections. It returns a deterministic no-data response without calling the LLM only when both current intersections and selected-day forecast site coverage are absent.

## Provider call and fallback

Provider/key/model come from saved AI settings. The Regional Grid per-brief vLLM reasoning override is applied to Executive, selected-day, and Hazard requests; null inherits the shared mode. The large-brief paths request the model's maximum output, subject to the actual prompt's remaining context and safety margin; the Executive prompt may use a smaller first allowance when needed to fit its bounded inputs. Typed `BEGIN_UNTRUSTED_*`/`END_UNTRUSTED_*` blocks delimit current analytics, forecast metrics, site labels, and hazard/intersection fields, and calls run at temperature 0.2 with a five-minute timeout. The shared adapter stitches bounded output continuations. Hazard truncation retries once with compact evidence; the provider maximum is still used and remaining context determines the effective allowance. Nonempty partial output is visibly labeled rather than presented as complete. Model completion failures and remaining empty output return a `[WARN]` result, which the API maps to HTTP 502 instead of a successful report.

Successful Executive, selected-day, and Hazard report prose is emoji-stripped before it is returned. The browser print views also sanitize the displayed Markdown.
