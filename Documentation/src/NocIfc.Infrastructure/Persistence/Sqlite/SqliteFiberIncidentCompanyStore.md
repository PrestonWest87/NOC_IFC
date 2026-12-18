# `SqliteFiberIncidentCompanyStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentCompanyStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentCompanyStore.cs)

Partial `SqliteFiberIncidentStore` implementation for company/type configuration and counted incident groups. Crew-type lead/phone/email values are persisted and returned with type configuration; configuration audit events contain IDs and outcomes, not contact values. Company/type deletion is blocked while referenced. Group assignment snapshots the current labels, enforces one group per type per incident, and writes group edits/milestones with timeline and non-sensitive audit events in the same transaction. Server UTC time is used for milestones; Released is terminal.
