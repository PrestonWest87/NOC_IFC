using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class RegionalHazard
{
    public int Id { get; set; }

    public string? HazardId { get; set; }

    public string? HazardType { get; set; }

    public string? Severity { get; set; }

    public string? Title { get; set; }

    public string? Description { get; set; }

    public string? Location { get; set; }

    public DateTime? UpdatedAt { get; set; }

    public DateTime? LastSeenAt { get; set; }

    public string Status { get; set; } = null!;

    public DateTime? SentAt { get; set; }

    public DateTime? EffectiveAt { get; set; }

    public DateTime? OnsetAt { get; set; }

    public DateTime? ExpiresAt { get; set; }

    public DateTime? EventEndingAt { get; set; }

    public string? MessageType { get; set; }

    public string? ReferencesJson { get; set; }

    public string? CoverageScope { get; set; }

    public string? CoveragePrecision { get; set; }
}
