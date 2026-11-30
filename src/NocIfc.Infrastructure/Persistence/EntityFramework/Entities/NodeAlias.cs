using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class NodeAlias
{
    public int Id { get; set; }

    public string? NodePattern { get; set; }

    public string? MappedLocationName { get; set; }

    public double? ConfidenceScore { get; set; }

    public bool? IsVerified { get; set; }
}
