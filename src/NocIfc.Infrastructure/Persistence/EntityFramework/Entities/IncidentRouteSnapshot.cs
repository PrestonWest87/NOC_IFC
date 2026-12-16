namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentRouteSnapshot
{
    public int Id { get; set; }
    public int IncidentId { get; set; }
    public string Kind { get; set; } = null!;
    public string StartSpliceId { get; set; } = null!;
    public string EndSpliceId { get; set; } = null!;
    public string RouteState { get; set; } = null!;
    public DateTime? RetrievedAtUtc { get; set; }
    public string? SourceRevision { get; set; }
    public string? SourceLinkId { get; set; }
    public string? SourceLinkNameSnapshot { get; set; }
    public double? TotalMeasuredLengthM { get; set; }
}
