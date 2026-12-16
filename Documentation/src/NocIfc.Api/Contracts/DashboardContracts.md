# `NocIfc.Api/Contracts/DashboardContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/DashboardContracts.cs`](../../../../src/NocIfc.Api/Contracts/DashboardContracts.cs)

## Dashboard response records

Defines explicit DTO mappings for dashboard metric counts, hourly metric history (`DashboardMetricSampleResponse`: `hour` as `yyyy-MM-ddTHH:mm:ssZ` plus the four counts), regional hazards (including CAP lifecycle/scope/precision), daily threat trends, internal-risk snapshots/history, and generation results. Outer JSON keys are fixed in snake_case; nested shared `CisRiskAssessment` records use the Web JSON camel-case policy. `InternalRiskResponse` includes assessment/status, serialized hardware/software arrays, scoring mode, and a compatibility `applied_overrides` placeholder (`"stored"` for auto/used) because older snapshots do not retain detailed override pairs. `InternalRiskGenerationResponse` returns the actual assessment, auto/used numeric values, and loaded-asset counts for a just-computed result.

`DashboardController` uses these mappers at the HTTP boundary; domain/application models are not returned directly. Hazard expiration/effectiveness filtering occurs before the response in dashboard queries, not in this DTO layer.
