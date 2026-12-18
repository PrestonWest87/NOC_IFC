# `FiberIncidentContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/FiberIncidentContracts.cs`](../../../../src/NocIfc.Api/Contracts/FiberIncidentContracts.cs)

Request/response adapters for the Fiber Incident Console. Incident creation timestamps are parsed from ISO-8601 strings only when they carry an explicit `Z` or numeric offset. Crew-group milestone requests contain only a milestone name; the application supplies server UTC time. Contracts cover company/type configuration, counted groups, affected sections, board metrics, communications, closure, and artifacts, using camel-case ASP.NET JSON naming. See [Fiber Incident Console API](../../../API.md#fiber-incident-console-fiber-incidents) for HTTP permissions/outcomes and [`specs/002-fiber-incident-console/contracts/fiber-incidents.md`](../../../../specs/002-fiber-incident-console/contracts/fiber-incidents.md) for payload details.
