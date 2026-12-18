# `FiberIncidentBoardQueries.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBoardQueries.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBoardQueries.cs)

Loads the compact active incident projection and combines it with process-local network-source status. [`FiberIncidentBoardMetrics`](FiberIncidentBoardMetrics.md) calculates age, assigned/dispatched/deployed/incomplete counts and company/type breakdowns, unique span lengths, and weighted restoration without reading closed history or KMZ bytes. Released groups do not count as deployed or incomplete.
