# `NocIfc.Api/Contracts/DashboardContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/DashboardContracts.cs`](../../../../src/NocIfc.Api/Contracts/DashboardContracts.cs)

## Dashboard response records

Defines explicit DTO mappings for dashboard metric counts, regional hazards (including CAP lifecycle/scope/precision), daily threat trends, internal-risk snapshots/history, and generation results. JSON keys are fixed in snake_case except nested shared `CisRiskAssessment` records, which use the Web JSON camel-case policy. `InternalRiskResponse` includes assessment/status, serialized hardware/software arrays, scoring mode, and a compatibility `applied_overrides` placeholder (`"stored"` for auto/used) because older snapshots do not retain detailed override pairs. `InternalRiskGenerationResponse` returns actual assessment, auto/used values, and loaded-asset counts for a just-computed result.

`DashboardController` uses these mappers at the HTTP boundary; domain/application models are not returned directly. Hazard expiration/effectiveness filtering occurs before the response in dashboard queries, not in this DTO layer.
