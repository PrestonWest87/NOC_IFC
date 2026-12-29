namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

/// <summary>An Intrusive MOP entered on the Global Dashboards Infrastructure tab.</summary>
public partial class InfrastructureMop
{
    public int Id { get; set; }

    public string WorkOrders { get; set; } = null!;

    public string Summary { get; set; } = null!;

    /// <summary>Low, Medium, or High.</summary>
    public string Level { get; set; } = null!;

    /// <summary>Central calendar date of the work, stored as yyyy-MM-dd.</summary>
    public string MopDate { get; set; } = null!;

    public string Description { get; set; } = null!;

    /// <summary>Username of the operator who added it.</summary>
    public string CreatedBy { get; set; } = null!;

    public DateTime CreatedAt { get; set; }

    /// <summary>The Fiber Maintenance Notification email this MOP was added from; unique, so a notice is suggested once.</summary>
    public int? SourceEmailId { get; set; }
}
