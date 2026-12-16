namespace NocIfc.Application.Abstractions.FiberIncidents;

/// <summary>A crew's latest assignment, when its incident is still active; Milestone is the latest recorded one, or ASSIGNED.</summary>
public sealed record ActiveCrewAssignment(
    int CrewIdentityId,
    int IncidentId,
    string ALocation,
    string ZLocation,
    string Milestone);
