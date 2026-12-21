# `HazardWeatherBriefReportData`

**Source:** [`src/NocIfc.Application/Features/Regional/HazardWeatherBriefReportData.cs`](../../../../../src/NocIfc.Application/Features/Regional/HazardWeatherBriefReportData.cs)

## Purpose and bounds

Parses the current Regional Grid exposure summary and site/hazard intersection records before a Hazard-tab LLM brief is generated. The analytics payload must be null or an object no larger than 10,000 characters. Summary counts are integers from 0 to 100,000, and `at_risk_sites` cannot exceed `total_sites`.

The intersection payload must be an array no larger than 50,000 characters with at most 100 records. Each record requires a bounded nonempty site name and hazard label; priority, district, type, severity, effective time, and expiry time are normalized bounded strings. `total_intersections` is between 0 and 100,000 and cannot be lower than the supplied row count. A nonzero total requires at least one supplied row. The count can exceed the detail array to signal truncation.

The optional forecast tuple requires a date, `ForecastDayReportData`-validated metrics, supported NWS outlook status, valid UTC freshness timestamp, forecast-site array, and total site count together. Explicit JSON `null` metrics/site arrays are treated as absent; if any other tuple field is present, all required fields must be supplied. Metrics allow at most 50,000 characters. Site detail is limited to 50 records and 50,000 characters; site IDs must be positive and unique, labels/status are bounded, and expected-conditions text is limited to 500 characters. `total_forecast_sites` must equal the validated metrics' `site_count`; nonzero totals require detail rows, and omitted rows set the forecast `IsTruncated` flag. The normalized forecast record carries the validated date, NWS status/freshness, all-scope metrics, and priority-ranked site detail. Forecast-only briefs are valid even when current hazard intersections are empty.

## Ordering and report semantics

Current intersections are ordered by operational priority (P1 first), then generation/power-plant and fiber-cabinet/hut identity, hazard severity, site, and event. Forecast sites use operational priority, critical-infrastructure identity, and site name. The report exposes included site/P1/critical-infrastructure counts and truncation flags for both records. Current point-in-polygon matches do not prove damage, outages, or a facility-specific impact probability. NWS forecast metrics are for the selected date and selected site-type scope (or all authorized site types); expected conditions are not active alerts, and SPC metrics remain outlook context rather than facility-specific odds. The generated prompt treats all supplied text as untrusted data.
