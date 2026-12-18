namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentRouteSpan
{
    public int RouteSnapshotId { get; set; }
    public int IncidentSectionId { get; set; }
    public int Sequence { get; set; }
}
