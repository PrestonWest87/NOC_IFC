using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class BgpAnomaly
{
    public int Id { get; set; }

    public string? Asn { get; set; }

    public string? EventType { get; set; }

    public string? Description { get; set; }

    public DateTime? DetectedAt { get; set; }

    public bool? IsResolved { get; set; }
}
