# `SqliteFiberIncidentStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentStore.cs)

Persists initial incident creation and reads detail/active-board projections. Creation writes the incident, circuit/crew snapshots, route/section/point membership, creation timeline, and non-sensitive audit row in one SQLite transaction. Board reads batch active roots, sections, and crews; detail reads load route/timeline/history children only for the selected incident. Related mutation implementations are split into the adjacent partial-store files, including [`SqliteFiberIncidentBriefStore`](SqliteFiberIncidentBriefStore.md) for the AI brief.
