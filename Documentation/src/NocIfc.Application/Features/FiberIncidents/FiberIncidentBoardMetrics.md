# `FiberIncidentBoardMetrics.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBoardMetrics.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBoardMetrics.cs)

Pure active-board aggregation. It counts a source span once across active incidents, includes restored spans until closure, marks unknown/conflicting measurements incomplete, suppresses restoration percentage when incomplete, and counts a crew as deployed only when dispatched and not completed.
