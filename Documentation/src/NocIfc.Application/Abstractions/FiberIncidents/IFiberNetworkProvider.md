# `IFiberNetworkProvider.cs`

**Source:** [`src/NocIfc.Application/Abstractions/FiberIncidents/IFiberNetworkProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/FiberIncidents/IFiberNetworkProvider.cs)

Read-only GIS port for authoritative endpoint trace, viewport layer, and transient per-link status. Application creation accepts an unverified/unavailable trace as pending and rejects only source-confirmed invalid, disconnected, or ambiguous topology.

The registered `UnverifiedFiberNetworkProvider` returns unavailable without creating an HTTP client or making a DNS/request call. Replace it with the bounded ArcGIS adapter only after the external auth, destination, and trace contract is confirmed.
