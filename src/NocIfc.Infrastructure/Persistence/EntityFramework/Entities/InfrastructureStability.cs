namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

/// <summary>One imported SolarWinds stability sample: a metric's availability percentage for the hour starting at <see cref="SampledAt"/> (UTC).</summary>
public partial class InfrastructureStability
{
    public int Id { get; set; }

    public string Metric { get; set; } = null!;

    public DateTime SampledAt { get; set; }

    public double Availability { get; set; }

    /// <summary>Average response time in milliseconds, when the report table has that column.</summary>
    public double? ResponseTimeMs { get; set; }

    /// <summary>Packet loss percentage, when the report table has that column.</summary>
    public double? PacketLoss { get; set; }

    /// <summary>Percent of the hour down, when the report table has that column.</summary>
    public double? PercentDown { get; set; }
}
