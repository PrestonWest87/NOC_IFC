namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentSection(
    int Id,
    int IncidentId,
    string GisSpanId,
    string Name,
    string FromNodeId,
    string ToNodeId,
    string GeometryGeoJson,
    double? MeasuredLengthM,
    string RestorationState,
    DateTime? RestoredAtUtc,
    int? RestoredBy,
    string? SourceRevision,
    string? SpanNumber = null,
    string? Section = null);
