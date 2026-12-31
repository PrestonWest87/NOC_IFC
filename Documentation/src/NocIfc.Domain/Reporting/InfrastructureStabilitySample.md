# `InfrastructureStabilitySample`

**Source:** [`src/NocIfc.Domain/Reporting/InfrastructureStabilitySample.cs`](../../../../src/NocIfc.Domain/Reporting/InfrastructureStabilitySample.cs)

`InfrastructureStabilitySample` represents one imported SolarWinds stability row:

- `Metric`: `swf`, `gt`, `datacenter`, or `backbone`;
- `SampledAtUtc`: start of the hour;
- `Availability`: percentage from 0 to 100;
- optional `ResponseTimeMs`, `PacketLoss`, and `PercentDown` (null if the report table lacks the column);
- `Node` (SolarWinds node caption), `Interface`, and `Description` for the device. `Node` and other device fields are empty for node-level tables.

A metric's hourly average across devices has an empty `Node`.

`InfrastructureStabilityDeviceSummary`: one device over a window: node, interface, description, the AIOps `Site` its alerts map to (or null), hours reported, averages, and `LowestAvailability` with `LowestAtUtc`.
