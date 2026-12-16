namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentCrewAssignment(
    int Id,
    int IncidentId,
    int CrewIdentityId,
    string CrewType,
    string? CompanyName,
    string CrewName,
    string? LeadName,
    string? Email,
    string? Phone,
    DateTime? DispatchedAtUtc,
    DateTime? OnSiteAtUtc,
    DateTime? WorkStartedAtUtc,
    DateTime? WorkCompletedAtUtc,
    DateTime CreatedAtUtc,
    int? CreatedBy);
