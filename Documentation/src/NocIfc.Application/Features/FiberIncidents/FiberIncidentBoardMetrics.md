# `FiberIncidentBoardMetrics.cs`

**Source:** [`src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBoardMetrics.cs`](../../../../../src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBoardMetrics.cs)

Pure active-board aggregation. It counts a source span once across active incidents, includes restored spans until closure, marks unknown/conflicting measurements incomplete, and suppresses restoration percentage when incomplete. Staffing totals multiply each counted group by its crew count; Released groups do not count as deployed or incomplete, even when Work completed is absent.
