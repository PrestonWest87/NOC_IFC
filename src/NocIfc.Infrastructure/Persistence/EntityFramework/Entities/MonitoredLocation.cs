using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class MonitoredLocation
{
    public int Id { get; set; }

    public string? Name { get; set; }

    public double? Lat { get; set; }

    public double? Lon { get; set; }

    public string? LocType { get; set; }

    public string? District { get; set; }

    public string? Priority { get; set; }

    public string? CurrentSpcRisk { get; set; }

    public DateTime? LastUpdated { get; set; }

    public bool? UnderMaintenance { get; set; }

    public DateTime? MaintenanceEtr { get; set; }

    public string? MaintenanceReason { get; set; }

    public DateTime? LastAutoTicket { get; set; }

    public DateTime? LastEscalationTicket { get; set; }

    public DateTime? LastAutoDispatch { get; set; }

    public DateTime? LastEscalationDispatch { get; set; }

    public string? StatusModifiedBy { get; set; }

    public DateTime? StatusModifiedAt { get; set; }

    public virtual ICollection<MonitoredLocationContact> MonitoredLocationContacts { get; set; } = new List<MonitoredLocationContact>();
}
