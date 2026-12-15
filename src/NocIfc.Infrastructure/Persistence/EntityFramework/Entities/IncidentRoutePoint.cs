namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentRoutePoint
{
    public int Id { get; set; }
    public int RouteSnapshotId { get; set; }
    public int IncidentId { get; set; }
    public string GisFeatureId { get; set; } = null!;
    public string Kind { get; set; } = null!;
    public string Name { get; set; } = null!;
    public string? OnSpanId { get; set; }
    public int? Sequence { get; set; }
    public string GeometryGeoJson { get; set; } = null!;
    public string? SourceRevision { get; set; }
}
