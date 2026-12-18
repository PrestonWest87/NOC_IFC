namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentCompany(
    int Id,
    string Name,
    DateTime CreatedAtUtc,
    int? CreatedBy,
    DateTime UpdatedAtUtc,
    int? UpdatedBy,
    IReadOnlyList<IncidentCrewType> CrewTypes);
