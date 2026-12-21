# `ForecastDayReportData`

**Source:** [`src/NocIfc.Application/Features/Regional/ForecastDayReportData.cs`](../../../../../src/NocIfc.Application/Features/Regional/ForecastDayReportData.cs)

## Purpose

Defines the bounded, normalized selected-day metrics used by the on-demand weather brief and selected-day forecast email. The request contains aggregate metrics—not raw forecasts, facility names, free-form forecast text, or caller-built HTML.

## Validation

`Parse` accepts an exact `YYYY-MM-DD` date and a JSON object no larger than 20,000 characters. Site counts are bounded to 100,000 and must be internally consistent. The priority breakdown must contain each of P1–P5 and Other exactly once, with totals matching the top-level site/forecast/precipitation counts. Precipitation probabilities must be null or within 0–100.

Condition and SPC category labels are fixed allow-lists; per-priority counts cannot exceed their site coverage. SPC data is optional for dates beyond Day 3. When present, it requires valid status values and a Day 1/2 set of Tornado, Hail, and Wind products or a Day 3 `All severe` product. Hazard probability/hatch totals must reconcile with the priority rows; probability values are bounded to 0–100.

The resulting immutable records are used to serialize safe prompt data or build server-side HTML charts. SPC probability and area matches remain outlook context, not facility-specific odds.
