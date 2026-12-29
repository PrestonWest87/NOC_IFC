# `InfrastructureStabilitySample`

**Source:** [`src/NocIfc.Domain/Reporting/InfrastructureStabilitySample.cs`](../../../../src/NocIfc.Domain/Reporting/InfrastructureStabilitySample.cs)

Record of one imported SolarWinds stability row: `Metric` id (`swf`, `gt`, `datacenter`, `backbone`), `SampledAtUtc` (start of the hour), `Availability` (percentage, 0–100), and the optional `ResponseTimeMs`, `PacketLoss`, and `PercentDown` (null when the report table lacks the column).
