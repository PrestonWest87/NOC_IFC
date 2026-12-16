# `SqliteFiberIncidentBriefStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentBriefStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentBriefStore.cs)

Partial of `SqliteFiberIncidentStore` implementing `IFiberIncidentBriefStore` over `fiber_incidents.ai_brief` and `ai_brief_generated_at_utc`. Saving a brief does not touch `updated_at_utc`, the close-out concurrency token, so generating a brief never invalidates an open close dialog. Saving to a missing incident throws `KeyNotFoundException`.
