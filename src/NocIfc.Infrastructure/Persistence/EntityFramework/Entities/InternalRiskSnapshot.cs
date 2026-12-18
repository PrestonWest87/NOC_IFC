using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class InternalRiskSnapshot
{
    public int Id { get; set; }

    public DateTime? Timestamp { get; set; }

    public double? Score { get; set; }

    public string? RiskLevel { get; set; }

    public int? TotalAssets { get; set; }

    public int? TotalOsintHits { get; set; }

    public int? CriticalOsintHits { get; set; }

    public string? HwDataJson { get; set; }

    public string? SwDataJson { get; set; }

    public string? ScoringDetailsJson { get; set; }
}
