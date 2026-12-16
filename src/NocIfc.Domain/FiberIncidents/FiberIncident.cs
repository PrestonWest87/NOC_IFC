namespace NocIfc.Domain.FiberIncidents;

public sealed record FiberIncident(
    int Id,
    string Status,
    DateTime StartedAtUtc,
    string ALocation,
    string ZLocation,
    string StartSpliceId,
    string EndSpliceId,
    string OnSiteContactName,
    string? OnSiteContactPhone,
    string? OnSiteContactEmail,
    string RouteState,
    DateTime? RouteRetrievedAtUtc,
    string? RouteSourceRevision,
    string? ClosureReason,
    string? ClosureBrief,
    DateTime? ClosureBriefGeneratedAtUtc,
    DateTime CreatedAtUtc,
    int? CreatedBy,
    DateTime UpdatedAtUtc,
    DateTime? ClosedAtUtc,
    int? ClosedBy);
