# `InfrastructureStabilitySample`

**Source:** [`src/NocIfc.Domain/Reporting/InfrastructureStabilitySample.cs`](../../../../src/NocIfc.Domain/Reporting/InfrastructureStabilitySample.cs)

`InfrastructureStabilitySample`: one imported SolarWinds stability row: `Metric` id (`swf`, `gt`, `datacenter`, `backbone`), `SampledAtUtc` (start of the hour), `Availability` (percentage, 0–100), the optional `ResponseTimeMs`, `PacketLoss`, and `PercentDown` (null when the report table lacks the column), and the device: `Node` (SolarWinds node caption), `Interface`, and `Description` (empty for node-level tables). A metric's hourly average across devices has an empty `Node`.

`InfrastructureStabilityDeviceSummary`: one device over a window: node, interface, description, the AIOps `Site` its alerts map to (or null), hours reported, averages, and `LowestAvailability` with `LowestAtUtc`.
