# `IncidentCommunicationDetail.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentCommunicationDetail.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentCommunicationDetail.cs)

Communication aggregate returned by the incident store, combining one draft with its append-only delivery attempts. The Application command adds company-scoped previews without changing the persisted recipient snapshot.
