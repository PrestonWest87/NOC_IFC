using NocIfc.Domain.FiberIncidents;

namespace NocIfc.Application.Abstractions.FiberIncidents;

public sealed record FiberIncidentBoardRecord(
    FiberIncident Incident,
    IReadOnlyList<IncidentSection> Sections,
    IReadOnlyList<IncidentCrewGroup> CrewGroups);
