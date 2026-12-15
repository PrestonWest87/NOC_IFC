namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

/// <summary>Resource Allocation's own status for a fiber site. No row means GOOD. Independent of AIOps.</summary>
public partial class ResourceSiteStatus
{
    public int SiteId { get; set; }

    public string Status { get; set; } = null!;

    public DateTime UpdatedAt { get; set; }

    public string? UpdatedBy { get; set; }

    public virtual MonitoredLocation Site { get; set; } = null!;
}
