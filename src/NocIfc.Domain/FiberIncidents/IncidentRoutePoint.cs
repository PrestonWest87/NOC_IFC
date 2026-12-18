namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentRoutePoint(
    int Id,
    int RouteSnapshotId,
    int IncidentId,
    string GisFeatureId,
    string Kind,
    string Name,
    string? OnSpanId,
    int? Sequence,
    string GeometryGeoJson,
    string? SourceRevision);
