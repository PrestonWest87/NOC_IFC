# `FiberIncident.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/FiberIncident.cs`](../../../../src/NocIfc.Domain/FiberIncidents/FiberIncident.cs)

Immutable lifecycle root for an active/closed fiber incident. It retains original A/Z descriptions and splice IDs, contact values, initial route status/provenance, closure reason/brief, and actor/time metadata. Network-source and directory data needed later is copied to incident-owned snapshots.

The matching SQLite entity is mapped by [`NocIfcDbContext`](../../NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.md); mutation rules are enforced by the Fiber Incident Application commands and transactional SQLite store.
