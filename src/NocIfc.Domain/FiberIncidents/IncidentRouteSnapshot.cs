namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentRouteSnapshot(
    int Id,
    int IncidentId,
    string Kind,
    string StartSpliceId,
    string EndSpliceId,
    string RouteState,
    DateTime? RetrievedAtUtc,
    string? SourceRevision,
    string? SourceLinkId,
    string? SourceLinkNameSnapshot,
    double? TotalMeasuredLengthM);
