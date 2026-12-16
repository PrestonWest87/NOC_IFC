# `SqliteFiberIncidentCommunicationStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentCommunicationStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentCommunicationStore.cs)

Partial incident-store implementation for recipient-group draft snapshots and per-company delivery attempts. Draft/send-state/timeline/audit writes are transactional; each completed group updates its attempt row and aggregate state. Global audit details contain incident/communication IDs and outcome only, never addresses or bodies.
