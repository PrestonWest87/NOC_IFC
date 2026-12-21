# `HazardWeatherBriefReportData`

**Source:** [`src/NocIfc.Application/Features/Regional/HazardWeatherBriefReportData.cs`](../../../../../src/NocIfc.Application/Features/Regional/HazardWeatherBriefReportData.cs)

## Purpose and bounds

Parses the current Regional Grid exposure summary and site/hazard intersection records before a Hazard-tab LLM brief is generated. The analytics payload must be null or an object no larger than 10,000 characters. Summary counts are integers from 0 to 100,000, and `at_risk_sites` cannot exceed `total_sites`.

The intersection payload must be an array no larger than 50,000 characters with at most 100 records. Each record requires a bounded nonempty site name and hazard label; priority, district, type, severity, effective time, and expiry time are normalized bounded strings. `total_intersections` is between 0 and 100,000 and cannot be lower than the supplied row count. A nonzero total requires at least one supplied row. The count can exceed the detail array to signal truncation.

## Ordering and report semantics

Records are ordered by operational priority (P1 first), then generation/power-plant and fiber-cabinet/hut identity, hazard severity, site, and event. The report exposes included site/P1/critical-infrastructure counts and whether detail was truncated. These are current point-in-polygon matches; they do not prove damage, outages, or a facility-specific impact probability. The generated prompt treats all supplied text as untrusted data.
