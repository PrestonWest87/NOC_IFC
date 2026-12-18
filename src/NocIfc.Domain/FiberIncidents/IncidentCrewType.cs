namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentCrewType(
    int Id,
    int CompanyId,
    string CompanyName,
    string Name,
    DateTime CreatedAtUtc,
    int? CreatedBy,
    DateTime UpdatedAtUtc,
    int? UpdatedBy);
