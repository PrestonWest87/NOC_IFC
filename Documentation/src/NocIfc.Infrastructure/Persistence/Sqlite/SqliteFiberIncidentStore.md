# `SqliteFiberIncidentStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentStore.cs)

Persists initial incident creation and reads detail/active-board projections. Creation writes the incident, circuit/counted-group snapshots, route/section/point membership, creation timeline, and non-sensitive audit row in one SQLite transaction. Board reads batch active roots, sections, and groups; detail reads load route/timeline/history children only for the selected incident and no longer query the retired individual-crew tables. Related mutation implementations are split into adjacent partial-store files, including [`SqliteFiberIncidentCompanyStore`](SqliteFiberIncidentCompanyStore.md), [`SqliteFiberIncidentResponseStore`](SqliteFiberIncidentResponseStore.md), and [`SqliteFiberIncidentBriefStore`](SqliteFiberIncidentBriefStore.md).
