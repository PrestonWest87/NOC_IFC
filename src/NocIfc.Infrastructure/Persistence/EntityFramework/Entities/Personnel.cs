namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class Personnel
{
    public int Id { get; set; }

    public string Name { get; set; } = null!;

    public string? Email { get; set; }

    public string? Phone { get; set; }

    public string Status { get; set; } = null!;

    public string SiteKind { get; set; } = null!;

    public int? SiteId { get; set; }

    public DateTime? OffDutyUntilUtc { get; set; }

    public DateTime CreatedAt { get; set; }

    public DateTime UpdatedAt { get; set; }

    public string? UpdatedBy { get; set; }

    public virtual MonitoredLocation? Site { get; set; }

    public virtual ICollection<Equipment> Equipment { get; set; } = new List<Equipment>();
}
