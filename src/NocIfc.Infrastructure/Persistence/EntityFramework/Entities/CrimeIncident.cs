using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class CrimeIncident
{
    public string Id { get; set; } = null!;

    public string? Category { get; set; }

    public string? RawTitle { get; set; }

    public DateTime? Timestamp { get; set; }

    public double? DistanceMiles { get; set; }

    public string? Severity { get; set; }

    public double? Lat { get; set; }

    public double? Lon { get; set; }

    public bool? IsAlertDispatched { get; set; }
}
