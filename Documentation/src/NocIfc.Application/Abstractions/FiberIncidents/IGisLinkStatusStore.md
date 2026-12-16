# `IGisLinkStatusStore.cs`

**Source:** [`src/NocIfc.Application/Abstractions/FiberIncidents/IGisLinkStatusStore.cs`](../../../../../src/NocIfc.Application/Abstractions/FiberIncidents/IGisLinkStatusStore.cs)

Process-local read/update/reset port for sanitized GIS link status. It deliberately has no persistence methods; a valid configured link begins `NOT_VERIFIED` after API startup and is never probed by a settings read/save.
