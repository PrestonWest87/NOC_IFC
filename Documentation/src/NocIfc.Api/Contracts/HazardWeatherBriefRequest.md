# `NocIfc.Api/Contracts/HazardWeatherBriefRequest.cs`

**Source:** [`src/NocIfc.Api/Contracts/HazardWeatherBriefRequest.cs`](../../../../src/NocIfc.Api/Contracts/HazardWeatherBriefRequest.cs)

## Request contract

`HazardWeatherBriefRequest` transports the compact `analytics` summary, raw JSON `affected_sites`, and `total_intersections` count for the Regional Grid Hazard brief. The analytics summary may carry the shared `selected_site_types` scope, up to 20 `site_type_breakdowns`, and a truncation flag. Its optional selected-day forecast fields are `forecast_date`, validated `forecast_data`, the NWS outlook status and valid UTC freshness timestamp, up to 50 raw `forecast_sites`, and `total_forecast_sites`. This DTO intentionally does not parse fields or enforce bounds; [`HazardWeatherBriefReportData`](../../NocIfc.Application/Features/Regional/HazardWeatherBriefReportData.md) validates and normalizes both hazard and forecast inputs before any data reaches the LLM prompt. The route requires the Regional Grid page, Hazard tab, and `reports.generate`.
