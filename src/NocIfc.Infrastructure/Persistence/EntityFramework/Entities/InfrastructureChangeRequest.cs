namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

/// <summary>One change request from the imported Helix change calendar; each import replaces the whole table.</summary>
public partial class InfrastructureChangeRequest
{
    public int Id { get; set; }

    /// <summary>CRQ followed by 12 digits.</summary>
    public string DisplayId { get; set; } = null!;

    public string Summary { get; set; } = null!;

    public string Status { get; set; } = null!;

    /// <summary>Helix risk level, 1-5.</summary>
    public int RiskLevel { get; set; }

    /// <summary>Scheduled start (UTC), when the export has a Start date.</summary>
    public DateTime? StartAt { get; set; }

    /// <summary>Scheduled end (UTC), when the export has an End date.</summary>
    public DateTime? EndAt { get; set; }

    /// <summary>When the calendar holding this row was imported (UTC).</summary>
    public DateTime ImportedAt { get; set; }
}
