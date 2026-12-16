# `IFiberNetworkProvider.cs`

**Source:** [`src/NocIfc.Application/Abstractions/FiberIncidents/IFiberNetworkProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/FiberIncidents/IFiberNetworkProvider.cs)

Read-only network-source port for endpoint trace, viewport layer, and transient source status. Application creation accepts an unverified/unavailable trace as pending and rejects only source-confirmed invalid, disconnected, or ambiguous topology.

The registered `UnverifiedFiberNetworkProvider` returns unavailable without opening a SQL connection while the actual table geometry and cable endpoint topology are unverified. Replace it with a bounded SQL `SELECT` adapter only after the operator's schema mappings are confirmed.
