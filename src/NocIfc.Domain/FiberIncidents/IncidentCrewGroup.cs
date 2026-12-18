namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentCrewGroup(
    int Id,
    int IncidentId,
    int CrewTypeId,
    string CompanyName,
    string CrewTypeName,
    int CrewCount,
    IReadOnlyList<string> LeadNames,
    DateTime? DispatchedAtUtc,
    DateTime? OnSiteAtUtc,
    DateTime? WorkStartedAtUtc,
    DateTime? WorkCompletedAtUtc,
    DateTime? ReleasedAtUtc,
    DateTime CreatedAtUtc,
    int? CreatedBy,
    DateTime UpdatedAtUtc,
    int? UpdatedBy,
    string? LeadName = null,
    string? Phone = null,
    string? Email = null);
