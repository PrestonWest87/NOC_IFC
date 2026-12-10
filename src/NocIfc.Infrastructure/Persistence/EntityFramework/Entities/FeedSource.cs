using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class FeedSource
{
    public int Id { get; set; }

    public string? Url { get; set; }

    public string? Name { get; set; }

    public bool? IsActive { get; set; }

    public string ReliabilityTier { get; set; } = "unknown";
}
