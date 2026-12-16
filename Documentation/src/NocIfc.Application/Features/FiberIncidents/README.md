# Fiber Incident Console — Application Feature

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/`](../../../../../src/NocIfc.Application/Features/FiberIncidents/)

This feature owns incident creation/detail, active-board aggregation, crew/milestone/range restoration, timeline notes, company-scoped Operational Email drafts, and close/KMZ retry use cases. Controllers enforce the page/action grants; the feature validates requests and uses `IFiberIncidentStore` for transactional state. GIS calls cross `IFiberNetworkProvider`; the current adapter is fail-closed while authentication, destination/DNS, and authoritative trace behavior await owner confirmation.

Key use cases: [`FiberIncidentCommands`](FiberIncidentCommands.md), [`FiberIncidentBoardQueries`](FiberIncidentBoardQueries.md), [`FiberIncidentResponseCommands`](FiberIncidentResponseCommands.md), [`IncidentCommunicationCommands`](IncidentCommunicationCommands.md), [`FiberIncidentClosureCommands`](FiberIncidentClosureCommands.md), and [`FiberIncidentBriefCommands`](FiberIncidentBriefCommands.md). Persistence is implemented by the adjacent SQLite partial-store pages; API contracts and operator workflows are in [API](../../../../API.md), [Data Flows](../../../../DATA_FLOWS.md), and [User Guide](../../../../USER_GUIDE.md).
