# `UnverifiedFiberNetworkProvider.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/FiberIncidents/UnverifiedFiberNetworkProvider.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/FiberIncidents/UnverifiedFiberNetworkProvider.cs)

Fail-closed `IFiberNetworkProvider` registered while GIS authentication and authoritative route-trace contracts are unconfirmed. Both route and viewport calls return `Unavailable`/`gis_auth_not_confirmed`; the class has no HTTP/DNS dependency and performs no upstream request. Replace it with the bounded, fake-tested HTTP provider only after owner approval.
