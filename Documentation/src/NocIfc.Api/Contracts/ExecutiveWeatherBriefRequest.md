# `NocIfc.Api/Contracts/ExecutiveWeatherBriefRequest.cs`

**Source:** [`src/NocIfc.Api/Contracts/ExecutiveWeatherBriefRequest.cs`](../../../../src/NocIfc.Api/Contracts/ExecutiveWeatherBriefRequest.cs)

## Request contract

`ExecutiveWeatherBriefRequest` accepts optional `analytics`, integer `p1_at_risk`, and an optional selected-day `forecast_date`/`forecast_data` pair. This DTO does not validate shapes or ranges; `ExecutiveWeatherBriefCommands` validates the consumed analytics and delegates the date/metric pair to `ForecastDayReportData`. The Executive UI applies active facility and site-type filters before aggregation, then sends only aggregate current and forecast metrics; it omits site names, district labels, and per-type breakdowns. The route requires the Regional Grid Executive Dash tab plus Generate Reports action.
