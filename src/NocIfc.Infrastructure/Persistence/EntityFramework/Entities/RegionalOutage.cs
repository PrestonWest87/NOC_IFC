using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class RegionalOutage
{
    public int Id { get; set; }

    public string? OutageType { get; set; }

    public string? Provider { get; set; }

    public string? Description { get; set; }

    public string? AffectedArea { get; set; }

    public double? Lat { get; set; }

    public double? Lon { get; set; }

    public double? RadiusKm { get; set; }

    public DateTime? DetectedAt { get; set; }

    public bool? IsResolved { get; set; }
}
