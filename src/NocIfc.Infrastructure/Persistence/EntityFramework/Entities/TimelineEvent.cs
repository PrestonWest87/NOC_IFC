using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class TimelineEvent
{
    public int Id { get; set; }

    public DateTime? Timestamp { get; set; }

    public string? Source { get; set; }

    public string? EventType { get; set; }

    public string? Message { get; set; }

    public string? SiteName { get; set; }
}
