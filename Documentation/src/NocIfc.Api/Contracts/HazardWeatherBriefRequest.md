# `NocIfc.Api/Contracts/HazardWeatherBriefRequest.cs`

**Source:** [`src/NocIfc.Api/Contracts/HazardWeatherBriefRequest.cs`](../../../../src/NocIfc.Api/Contracts/HazardWeatherBriefRequest.cs)

## Request contract

`HazardWeatherBriefRequest` transports the compact `analytics` summary, raw JSON `affected_sites`, and `total_intersections` count for the Regional Grid Hazard brief. This DTO intentionally does not parse site fields or enforce bounds; [`HazardWeatherBriefReportData`](../../NocIfc.Application/Features/Regional/HazardWeatherBriefReportData.md) owns validation and normalization before any data reaches the LLM prompt. The route requires the Regional Grid page, Hazard tab, and `reports.generate`.
