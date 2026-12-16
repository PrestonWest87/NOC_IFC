namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

/// <summary>
/// The operator's Resource Allocation status and comment for a fiber site; no row means GOOD. The status a site shows also
/// depends on its equipment, which is derived on read and never stored here. Independent of AIOps.
/// </summary>
public partial class ResourceSiteStatus
{
    public int SiteId { get; set; }

    public string Status { get; set; } = null!;

    public string? Note { get; set; }

    public DateTime UpdatedAt { get; set; }

    public string? UpdatedBy { get; set; }

    public virtual MonitoredLocation Site { get; set; } = null!;
}
