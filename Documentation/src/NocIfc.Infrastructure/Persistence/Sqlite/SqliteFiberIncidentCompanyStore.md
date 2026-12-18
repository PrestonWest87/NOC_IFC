# `SqliteFiberIncidentCompanyStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentCompanyStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentCompanyStore.cs)

Partial `SqliteFiberIncidentStore` implementation for name-only company/type configuration and counted incident groups. Group lead name/phone/email are persisted per incident separately from the retained lead-name roster. Company/type deletion is blocked while referenced. Group assignment snapshots the current labels, enforces one group per type per incident, and writes group edits/milestones with timeline and non-sensitive audit events in the same transaction; audit/timeline summaries omit contact values. Server UTC time is used for milestones; Released is terminal.
