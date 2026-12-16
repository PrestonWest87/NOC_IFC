namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentCrewIdentity(
    int Id,
    string CrewType,
    string? CompanyName,
    string CrewName,
    string? LeadName,
    string? Email,
    string? Phone,
    DateTime CreatedAtUtc,
    int? CreatedBy,
    DateTime UpdatedAtUtc);
