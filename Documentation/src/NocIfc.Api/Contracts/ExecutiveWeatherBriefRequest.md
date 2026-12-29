# `NocIfc.Api/Contracts/ExecutiveWeatherBriefRequest.cs`

**Source:** [`src/NocIfc.Api/Contracts/ExecutiveWeatherBriefRequest.cs`](../../../../src/NocIfc.Api/Contracts/ExecutiveWeatherBriefRequest.cs)

## Request contract

`ExecutiveWeatherBriefRequest` accepts raw optional `analytics`, integer `p1_at_risk`, and an optional selected-day `forecast_date`/`forecast_data` pair. This DTO does not validate shapes or ranges; `ExecutiveWeatherBriefCommands` validates analytics and delegates the date/metric pair to `ForecastDayReportData`. The Executive UI sends current exposure metrics scoped to the active site-type filters together with the selected forecast date and type-scoped metrics. The route requires Regional Grid Executive Dash tab plus Generate Reports action.
