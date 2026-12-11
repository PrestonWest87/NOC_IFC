using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class CloudOutage
{
    public int Id { get; set; }

    public string? Provider { get; set; }

    public string? Service { get; set; }

    public string? Title { get; set; }

    public string? Description { get; set; }

    public string? Link { get; set; }

    public bool? IsResolved { get; set; }

    public DateTime? UpdatedAt { get; set; }

    public string? ExternalId { get; set; }

    public string? StatusCode { get; set; }

    public bool IsMaintenance { get; set; }

    public DateTime? WindowStart { get; set; }

    public DateTime? WindowEnd { get; set; }
}
