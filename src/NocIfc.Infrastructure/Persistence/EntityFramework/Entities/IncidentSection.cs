namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentSection
{
    public int Id { get; set; }
    public int IncidentId { get; set; }
    public string GisSpanId { get; set; } = null!;
    public string Name { get; set; } = null!;
    public string FromNodeId { get; set; } = null!;
    public string ToNodeId { get; set; } = null!;
    public string GeometryGeoJson { get; set; } = null!;
    public double? MeasuredLengthM { get; set; }
    public string RestorationState { get; set; } = null!;
    public DateTime? RestoredAtUtc { get; set; }
    public int? RestoredBy { get; set; }
    public string? SourceRevision { get; set; }
    public string? SpanNumber { get; set; }
    public string? Section { get; set; }
}
