# `FiberIncidentBoardQueries.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBoardQueries.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBoardQueries.cs)

Loads the compact active incident projection and combines it with process-local network-source status. [`FiberIncidentBoardMetrics`](FiberIncidentBoardMetrics.md) calculates age, deployed/dispatched/incomplete crew counts, unique span lengths, and weighted restoration without reading closed history or KMZ bytes.
