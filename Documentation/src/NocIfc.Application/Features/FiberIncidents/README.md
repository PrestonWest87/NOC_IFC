# Fiber Incident Console — Application Feature

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/`](../../../../../src/NocIfc.Application/Features/FiberIncidents/)

This feature owns incident creation/detail, active-board aggregation, crew/milestone/range restoration, timeline notes, company-scoped Operational Email drafts, and close/KMZ retry use cases. Controllers enforce the page/action grants; the feature validates requests and uses `IFiberIncidentStore` for transactional state. The SQL Server setup currently validates the connection and discovers table metadata using read-only queries. `IFiberNetworkProvider` remains fail-closed until actual spatial and cable topology mappings are confirmed.

Key use cases: [`FiberIncidentCommands`](FiberIncidentCommands.md), [`FiberIncidentBoardQueries`](FiberIncidentBoardQueries.md), [`FiberIncidentResponseCommands`](FiberIncidentResponseCommands.md), [`IncidentCommunicationCommands`](IncidentCommunicationCommands.md), [`FiberIncidentClosureCommands`](FiberIncidentClosureCommands.md), and [`FiberIncidentBriefCommands`](FiberIncidentBriefCommands.md). Persistence is implemented by the adjacent SQLite partial-store pages; API contracts and operator workflows are in [API](../../../../API.md), [Data Flows](../../../../DATA_FLOWS.md), and [User Guide](../../../../USER_GUIDE.md).
