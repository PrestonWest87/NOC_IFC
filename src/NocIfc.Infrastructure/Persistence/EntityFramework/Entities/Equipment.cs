namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class Equipment
{
    public int Id { get; set; }

    public string Name { get; set; } = null!;

    public string Category { get; set; } = null!;

    public string Status { get; set; } = null!;

    public string StatusDescription { get; set; } = null!;

    public string LocationKind { get; set; } = null!;

    public int? SiteId { get; set; }

    public int? TechId { get; set; }

    public string? OffsiteCustodian { get; set; }

    public bool IsPermanent { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime UpdatedAt { get; set; }

    public string? UpdatedBy { get; set; }

    public virtual MonitoredLocation? Site { get; set; }

    public virtual Personnel? Tech { get; set; }

    public virtual EquipmentCategory CategoryNavigation { get; set; } = null!;
}
