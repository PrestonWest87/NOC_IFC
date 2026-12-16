# `GisLinkStatusStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/FiberIncidents/GisLinkStatusStore.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/FiberIncidents/GisLinkStatusStore.cs)

Concurrent process-local map of sanitized per-link status. Missing keys read as `NOT_VERIFIED`; API restart clears all statuses. Settings reads/saves do not call this store to trigger a probe.
