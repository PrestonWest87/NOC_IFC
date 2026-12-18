# `IncidentTimelineEntry.cs`

**Source:** [`src/NocIfc.Domain/FiberIncidents/IncidentTimelineEntry.cs`](../../../../src/NocIfc.Domain/FiberIncidents/IncidentTimelineEntry.cs)

Append-only incident event/note with event and recorded times, actor snapshot, and optional section/communication/route/range references. The legacy individual crew-assignment reference remains for history; current group-milestone paths do not populate it or resolve it against the retired assignment table. It is separate from global audit details, which do not copy recipient lists or message bodies.
