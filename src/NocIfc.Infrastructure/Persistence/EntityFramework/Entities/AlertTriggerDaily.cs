namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

/// <summary>
/// How many times a node at a site raised a SolarWinds alert on one UTC day. Resolution events are not counted,
/// and rows outlive the 7-day alert retention so repeat offenders can be tracked.
/// </summary>
public partial class AlertTriggerDaily
{
    public int Id { get; set; }

    public DateTime TriggerDate { get; set; }

    public string NodeName { get; set; } = null!;

    public string Site { get; set; } = null!;

    public string? DeviceType { get; set; }

    public int TriggerCount { get; set; }

    public DateTime LastTriggeredAt { get; set; }
}
