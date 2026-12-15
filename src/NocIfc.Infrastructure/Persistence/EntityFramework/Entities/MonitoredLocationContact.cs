using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class MonitoredLocationContact
{
    public int Id { get; set; }

    public int MonitoredLocationId { get; set; }

    public string? Name { get; set; }

    public string? Phone { get; set; }

    public string? Email { get; set; }

    public int SortOrder { get; set; }

    public virtual MonitoredLocation MonitoredLocation { get; set; } = null!;
}
