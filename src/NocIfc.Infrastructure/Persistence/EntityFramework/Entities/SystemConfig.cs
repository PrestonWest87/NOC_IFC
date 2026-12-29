using System;
using System.Collections.Generic;

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public partial class SystemConfig
{
    public int Id { get; set; }

    public string? LlmEndpoint { get; set; }

    public string? LlmApiKey { get; set; }

    public string? LlmModelName { get; set; }

    public bool? IsActive { get; set; }

    public string? TechStack { get; set; }

    public string? MonitoredAsns { get; set; }

    public string? RollingSummary { get; set; }

    public DateTime? RollingSummaryTime { get; set; }

    public string? SmtpServer { get; set; }

    public int? SmtpPort { get; set; }

    public string? SmtpUsername { get; set; }

    public string? SmtpPassword { get; set; }

    public string? SmtpSender { get; set; }

    public string? SmtpRecipient { get; set; }

    public bool? SmtpEnabled { get; set; }

    public double? BaselineOverrideCyber { get; set; }

    public double? BaselineOverridePhys { get; set; }

    public string? UnifiedBrief { get; set; }

    public DateTime? UnifiedBriefTime { get; set; }

    public string? GlobalBrief { get; set; }

    public DateTime? GlobalBriefTime { get; set; }

    public string? InternalBrief { get; set; }

    public DateTime? InternalBriefTime { get; set; }

    public string? LastGlobalRisk { get; set; }

    public string? LastInternalRisk { get; set; }

    public DateTime? LastRiskAlertTime { get; set; }

    public int? SysCountermeasures { get; set; }

    public int? NetCountermeasures { get; set; }

    public bool FailedLoginAlertEnabled { get; set; }

    public string FailedLoginAlertRecipients { get; set; } = null!;

    public int FailedLoginAlertThreshold { get; set; }

    public int FailedLoginAlertWindowMinutes { get; set; }

    public DateTime? FailedLoginAlertLastSent { get; set; }

    public string? ScoringMode { get; set; }

    public int? CyberCriticalityOverride { get; set; }

    public int? CyberLethalityOverride { get; set; }

    public int? PhysicalCriticalityOverride { get; set; }

    public int? PhysicalLethalityOverride { get; set; }

    public int? InternalCriticalityOverride { get; set; }

    public int? InternalLethalityOverride { get; set; }

    public int? GlobalRiskOffset { get; set; }

    public int? InternalRiskOffset { get; set; }

    public string? AlertedEqIds { get; set; }

    public string? AlertedWildfireIds { get; set; }

    public string? WildfireProximityState { get; set; }

    public int? LlmContextWindow { get; set; }

    public bool? LlmEnableThinking { get; set; }

    public bool? LlmGlobalBriefEnableThinking { get; set; }

    public bool? LlmInternalBriefEnableThinking { get; set; }

    public bool? LlmRegionalWeatherBriefEnableThinking { get; set; }

    public bool? LlmResourceBriefEnableThinking { get; set; }

    public bool? LlmInfrastructureStabilityBriefEnableThinking { get; set; }

    public bool? LlmUnifiedBriefEnableThinking { get; set; }

    public string? PublicAppUrl { get; set; }

    /// <summary>Resource Management home base (a monitored site); null means LR Campus.</summary>
    public int? ResourceHomeBaseSiteId { get; set; }

    public string? ReadinessBrief { get; set; }

    public DateTime? ReadinessBriefTime { get; set; }

    public int PermissionCatalogVersion { get; set; }

    public int SchedulerRevision { get; set; }

    public int SchedulerAppliedRevision { get; set; }

    public string LlmProvider { get; set; } = null!;

    public string? RiskAlertRecipients { get; set; }

    public string? RemedyforceTicketEmail { get; set; }

    public string? NocNotifyEmail { get; set; }

    public string? NocOnpageEmail { get; set; }

    public string? ItnetworkOnpageEmail { get; set; }

    public string? ElasticUrl { get; set; }

    public string? SapStatusFeedUrl { get; set; }

    public string? ElasticApiKey { get; set; }

    public bool? ElasticVerifyCerts { get; set; }

    public string? ElasticCaCerts { get; set; }

    public double? ElasticRequestTimeout { get; set; }

    public int? ElasticMaxResults { get; set; }

    public string? CrimeAlertSms { get; set; }

    public string? CrimeAlertEmail { get; set; }

    public string? GisLinksJson { get; set; }

    public string? GisCredentialJson { get; set; }

    public string? FiberNetworkDatabaseConfigJson { get; set; }

    public string? FiberNetworkDatabasePassword { get; set; }

    public string? FiberNetworkDatabaseTablesJson { get; set; }

    public string? BrandingSettingsJson { get; set; }

    public DateTime? UpdatedAtUtc { get; set; }

    public string? UpdatedBy { get; set; }
}
