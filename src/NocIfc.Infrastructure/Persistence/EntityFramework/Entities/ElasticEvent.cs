using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class ElasticEvent
{
    public string Id { get; set; } = null!;

    public DateTime? Timestamp { get; set; }

    public string? IndexName { get; set; }

    public string? Severity { get; set; }

    public string? Message { get; set; }

    public string? SourceIp { get; set; }

    public string? EventCategory { get; set; }
}
