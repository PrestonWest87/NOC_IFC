using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class HardwareAsset
{
    public int Id { get; set; }

    public string IpAddress { get; set; } = null!;

    public string? AssetName { get; set; }

    public string? HostType { get; set; }

    public string? IpAddresses { get; set; }

    public string? OperatingSystem { get; set; }

    public string? OsArchitecture { get; set; }

    public string? OsFamily { get; set; }

    public string? OsProduct { get; set; }

    public string? OsVendor { get; set; }

    public string? OsVersion { get; set; }

    public int? Instances { get; set; }

    public int? CriticalInstances { get; set; }

    public int? SevereInstances { get; set; }

    public int? ModerateInstances { get; set; }

    public int? Vulnerabilities { get; set; }

    public int? CriticalVulnerabilities { get; set; }

    public int? SevereVulnerabilities { get; set; }

    public int? ModerateVulnerabilities { get; set; }

    public int? ExploitCount { get; set; }

    public int? MalwareCount { get; set; }

    public double? RawRiskScore { get; set; }

    public double? RiskScore { get; set; }

    public DateTime? LastUpdated { get; set; }
}
