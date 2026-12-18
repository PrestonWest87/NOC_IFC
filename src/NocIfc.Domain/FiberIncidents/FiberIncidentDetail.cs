namespace NocIfc.Domain.FiberIncidents;

public sealed record FiberIncidentDetail(
    FiberIncident Incident,
    IReadOnlyList<IncidentRouteSnapshot> Routes,
    IReadOnlyList<IncidentSection> Sections,
    IReadOnlyList<IncidentRouteSpan> RouteSpans,
    IReadOnlyList<IncidentRoutePoint> RoutePoints,
    IReadOnlyList<IncidentCircuitSnapshot> Circuits,
    IReadOnlyList<IncidentCrewGroup> CrewGroups,
    IReadOnlyList<IncidentTimelineEntry> Timeline);
