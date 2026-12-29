namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

/// <summary>
/// A device or interface named in the SolarWinds stability report, stored once per metric. <see cref="Node"/> is the
/// SolarWinds node caption (the same name <c>solarwinds_alerts.node_name</c> carries); SWF and Network Backbone rows also
/// name an <see cref="Interface"/> and its <see cref="Description"/> ("Node - Interface · Description").
/// </summary>
public partial class InfrastructureStabilityDevice
{
    public int Id { get; set; }

    public string Metric { get; set; } = null!;

    public string Node { get; set; } = null!;

    /// <summary>Empty for node-level tables (G&amp;T and Data Center).</summary>
    public string Interface { get; set; } = null!;

    /// <summary>The interface description from the latest import; empty when the report gave none.</summary>
    public string Description { get; set; } = null!;

    public virtual ICollection<InfrastructureStability> Samples { get; set; } = new List<InfrastructureStability>();
}
