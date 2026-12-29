using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore;
using NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

namespace NocIfc.Infrastructure.Persistence.EntityFramework;

public partial class NocIfcDbContext : DbContext
{
    public NocIfcDbContext(DbContextOptions<NocIfcDbContext> options)
        : base(options)
    {
    }

    public virtual DbSet<AccountAuditEvent> AccountAuditEvents { get; set; }

    public virtual DbSet<Article> Articles { get; set; }

    public virtual DbSet<BgpAnomaly> BgpAnomalies { get; set; }

    public virtual DbSet<CloudOutage> CloudOutages { get; set; }

    public virtual DbSet<CrimeIncident> CrimeIncidents { get; set; }

    public virtual DbSet<CveItem> CveItems { get; set; }

    public virtual DbSet<DailyBriefing> DailyBriefings { get; set; }

    public virtual DbSet<DailyThreatScore> DailyThreatScores { get; set; }

    public virtual DbSet<DashboardMetricHistory> DashboardMetricHistory { get; set; }

    public virtual DbSet<InfrastructureStability> InfrastructureStability { get; set; }

    public virtual DbSet<InfrastructureStabilityDevice> InfrastructureStabilityDevices { get; set; }

    public virtual DbSet<InfrastructureChangeRequest> InfrastructureChangeRequests { get; set; }

    public virtual DbSet<InfrastructureMop> InfrastructureMops { get; set; }

    public virtual DbSet<ElasticEvent> ElasticEvents { get; set; }

    public virtual DbSet<EmailChangeRequest> EmailChangeRequests { get; set; }

    public virtual DbSet<ExtractedIoc> ExtractedIocs { get; set; }

    public virtual DbSet<FailedLoginAttempt> FailedLoginAttempts { get; set; }

    public virtual DbSet<FeedSource> FeedSources { get; set; }

    public virtual DbSet<Equipment> Equipment { get; set; }

    public virtual DbSet<EquipmentCategory> EquipmentCategories { get; set; }

    public virtual DbSet<FiberEmailContact> FiberEmailContacts { get; set; }

    public virtual DbSet<FiberIncident> FiberIncidents { get; set; }

    public virtual DbSet<IncidentCircuitSnapshot> IncidentCircuitSnapshots { get; set; }

    public virtual DbSet<IncidentSection> IncidentSections { get; set; }

    public virtual DbSet<IncidentRouteSnapshot> IncidentRouteSnapshots { get; set; }

    public virtual DbSet<IncidentRouteSpan> IncidentRouteSpans { get; set; }

    public virtual DbSet<IncidentRoutePoint> IncidentRoutePoints { get; set; }

    public virtual DbSet<IncidentCrewIdentity> IncidentCrewIdentities { get; set; }

    public virtual DbSet<IncidentCrewAssignment> IncidentCrewAssignments { get; set; }

    public virtual DbSet<FiberIncidentCompany> FiberIncidentCompanies { get; set; }

    public virtual DbSet<FiberIncidentCrewType> FiberIncidentCrewTypes { get; set; }

    public virtual DbSet<FiberIncidentCrewGroup> FiberIncidentCrewGroups { get; set; }

    public virtual DbSet<IncidentTimelineEntry> IncidentTimelineEntries { get; set; }

    public virtual DbSet<IncidentCommunication> IncidentCommunications { get; set; }

    public virtual DbSet<IncidentCommunicationDelivery> IncidentCommunicationDeliveries { get; set; }

    public virtual DbSet<IncidentArtifact> IncidentArtifacts { get; set; }

    public virtual DbSet<GeojsonCache> GeojsonCaches { get; set; }

    public virtual DbSet<HardwareAsset> HardwareAssets { get; set; }

    public virtual DbSet<InternalRiskSnapshot> InternalRiskSnapshots { get; set; }

    public virtual DbSet<Keyword> Keywords { get; set; }

    public virtual DbSet<Microsoft365StatusState> Microsoft365StatusStates { get; set; }

    public virtual DbSet<MonitoredLocation> MonitoredLocations { get; set; }

    public virtual DbSet<MonitoredLocationContact> MonitoredLocationContacts { get; set; }

    public virtual DbSet<NetworkOrderCircuit> NetworkOrderCircuits { get; set; }

    public virtual DbSet<NodeAlias> NodeAliases { get; set; }

    public virtual DbSet<OnpageEmailContact> OnpageEmailContacts { get; set; }

    public virtual DbSet<OperationalEmail> OperationalEmails { get; set; }

    public virtual DbSet<OperationalEmailAttachment> OperationalEmailAttachments { get; set; }

    public virtual DbSet<OperationalEmailDelivery> OperationalEmailDeliveries { get; set; }

    public virtual DbSet<OperationalEmailSignature> OperationalEmailSignatures { get; set; }

    public virtual DbSet<OperationalEmailTemplate> OperationalEmailTemplates { get; set; }

    public virtual DbSet<PasswordResetRequest> PasswordResetRequests { get; set; }

    public virtual DbSet<PasswordResetToken> PasswordResetTokens { get; set; }

    public virtual DbSet<Personnel> Personnel { get; set; }

    public virtual DbSet<ResourceSiteStatus> ResourceSiteStatuses { get; set; }

    public virtual DbSet<RegionalHazard> RegionalHazards { get; set; }

    public virtual DbSet<RegionalOutage> RegionalOutages { get; set; }

    public virtual DbSet<RegistrationInvite> RegistrationInvites { get; set; }

    public virtual DbSet<Role> Roles { get; set; }

    public virtual DbSet<RolePermission> RolePermissions { get; set; }

    public virtual DbSet<RoleSiteType> RoleSiteTypes { get; set; }

    public virtual DbSet<SavedReport> SavedReports { get; set; }

    public virtual DbSet<SchedulerJobConfig> SchedulerJobConfigs { get; set; }

    public virtual DbSet<ShiftLog> ShiftLogs { get; set; }

    public virtual DbSet<SoftwareAsset> SoftwareAssets { get; set; }

    public virtual DbSet<SolarwindsAlert> SolarwindsAlerts { get; set; }

    public virtual DbSet<SystemConfig> SystemConfigs { get; set; }

    public virtual DbSet<ThreatSourceSyncState> ThreatSourceSyncStates { get; set; }

    public virtual DbSet<TimelineEvent> TimelineEvents { get; set; }

    public virtual DbSet<User> Users { get; set; }

    public virtual DbSet<UserRole> UserRoles { get; set; }

    public virtual DbSet<UserSession> UserSessions { get; set; }

    public virtual DbSet<UserWeatherPref> UserWeatherPrefs { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<AccountAuditEvent>(entity =>
        {
            entity.ToTable("account_audit_events");

            entity.HasIndex(e => e.ActorUserId, "ix_account_audit_events_actor_user_id");

            entity.HasIndex(e => e.CreatedAt, "ix_account_audit_events_created_at");

            entity.HasIndex(e => e.EventType, "ix_account_audit_events_event_type");

            entity.HasIndex(e => e.Id, "ix_account_audit_events_id");

            entity.HasIndex(e => e.SubjectUserId, "ix_account_audit_events_subject_user_id");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.ActorUserId).HasColumnName("actor_user_id");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.EventDetail)
                .HasColumnType("JSON")
                .HasColumnName("event_detail");
            entity.Property(e => e.EventType)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("event_type");
            entity.Property(e => e.SubjectUserId).HasColumnName("subject_user_id");

            entity.HasOne(d => d.ActorUser).WithMany(p => p.AccountAuditEventActorUsers).HasForeignKey(d => d.ActorUserId);

            entity.HasOne(d => d.SubjectUser).WithMany(p => p.AccountAuditEventSubjectUsers).HasForeignKey(d => d.SubjectUserId);
        });

        modelBuilder.Entity<Article>(entity =>
        {
            entity.ToTable("articles");

            entity.HasIndex(e => e.Category, "ix_articles_category");

            entity.HasIndex(e => e.EnrichmentStatus, "ix_articles_enrichment_status");

            entity.HasIndex(e => e.Id, "ix_articles_id");

            entity.HasIndex(e => e.IngestedAt, "ix_articles_ingested_at");

            entity.HasIndex(e => e.IsPinned, "ix_articles_is_pinned");

            entity.HasIndex(e => e.Link, "ix_articles_link").IsUnique();

            entity.HasIndex(e => e.PublishedDate, "ix_articles_published_date");

            entity.HasIndex(e => new { e.PublishedDate, e.Score, e.IsPinned }, "ix_articles_published_score_pinned");

            entity.HasIndex(e => e.Score, "ix_articles_score");

            entity.HasIndex(e => e.Source, "ix_articles_source");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.AiBluf).HasColumnName("ai_bluf");
            entity.Property(e => e.Category)
                .HasColumnType("VARCHAR")
                .HasColumnName("category");
            entity.Property(e => e.EnrichmentAttempts).HasColumnName("enrichment_attempts");
            entity.Property(e => e.EnrichmentStatus)
                .HasColumnType("VARCHAR")
                .HasColumnName("enrichment_status");
            entity.Property(e => e.FullContent).HasColumnName("full_content");
            entity.Property(e => e.HumanFeedback).HasColumnName("human_feedback");
            entity.Property(e => e.IngestedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("ingested_at");
            entity.Property(e => e.IsBubbled)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_bubbled");
            entity.Property(e => e.IsPinned)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_pinned");
            entity.Property(e => e.KeywordsFound)
                .HasColumnType("JSON")
                .HasColumnName("keywords_found");
            entity.Property(e => e.LastEnrichedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("last_enriched_at");
            entity.Property(e => e.LastEnrichmentError).HasColumnName("last_enrichment_error");
            entity.Property(e => e.Link)
                .HasColumnType("VARCHAR")
                .HasColumnName("link");
            entity.Property(e => e.PublishedDate)
                .HasColumnType("DATETIME")
                .HasColumnName("published_date");
            entity.Property(e => e.Score)
                .HasColumnType("FLOAT")
                .HasColumnName("score");
            entity.Property(e => e.ScoreBase)
                .HasColumnType("FLOAT")
                .HasColumnName("score_base");
            entity.Property(e => e.ManualScoreBoost)
                .HasDefaultValue(0)
                .HasColumnName("manual_score_boost");
            entity.Property(e => e.LegacyScore)
                .HasColumnType("FLOAT")
                .HasColumnName("legacy_score");
            entity.Property(e => e.ScoreStatus)
                .IsRequired()
                .HasDefaultValue("legacy")
                .HasColumnType("TEXT")
                .HasColumnName("score_status");
            entity.Property(e => e.ScoreMethodVersion).HasColumnName("score_method_version");
            entity.Property(e => e.ScoreAssessedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("score_assessed_at");
            entity.Property(e => e.ScoreDetailsJson)
                .HasColumnType("TEXT")
                .HasColumnName("score_details_json");
            entity.Property(e => e.Source)
                .HasColumnType("VARCHAR")
                .HasColumnName("source");
            entity.Property(e => e.StoryGroup)
                .HasColumnType("VARCHAR")
                .HasColumnName("story_group");
            entity.Property(e => e.Summary).HasColumnName("summary");
            entity.Property(e => e.Title)
                .HasColumnType("VARCHAR")
                .HasColumnName("title");
        });

        modelBuilder.Entity<BgpAnomaly>(entity =>
        {
            entity.ToTable("bgp_anomalies");

            entity.HasIndex(e => e.Asn, "ix_bgp_anomalies_asn");

            entity.HasIndex(e => e.Id, "ix_bgp_anomalies_id");

            entity.HasIndex(e => e.IsResolved, "ix_bgp_anomalies_is_resolved");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Asn)
                .HasColumnType("VARCHAR")
                .HasColumnName("asn");
            entity.Property(e => e.Description).HasColumnName("description");
            entity.Property(e => e.DetectedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("detected_at");
            entity.Property(e => e.EventType)
                .HasColumnType("VARCHAR")
                .HasColumnName("event_type");
            entity.Property(e => e.IsResolved)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_resolved");
        });

        modelBuilder.Entity<CloudOutage>(entity =>
        {
            entity.ToTable("cloud_outages");

            entity.HasIndex(e => e.Id, "ix_cloud_outages_id");

            entity.HasIndex(e => e.IsResolved, "ix_cloud_outages_is_resolved");

            entity.HasIndex(e => e.Provider, "ix_cloud_outages_provider");

            entity.HasIndex(e => new { e.IsResolved, e.UpdatedAt }, "ix_cloud_outages_resolved_updated");

            entity.HasIndex(e => e.UpdatedAt, "ix_cloud_outages_updated_at");

            entity.HasIndex(e => new { e.Provider, e.ExternalId }, "uq_cloud_outages_provider_external_id").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Description).HasColumnName("description");
            entity.Property(e => e.ExternalId)
                .HasColumnType("VARCHAR(255)")
                .HasColumnName("external_id");
            entity.Property(e => e.IsMaintenance)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_maintenance");
            entity.Property(e => e.IsResolved)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_resolved");
            entity.Property(e => e.Link)
                .HasColumnType("VARCHAR")
                .HasColumnName("link");
            entity.Property(e => e.Provider)
                .HasColumnType("VARCHAR")
                .HasColumnName("provider");
            entity.Property(e => e.WindowEnd)
                .HasColumnType("DATETIME")
                .HasColumnName("window_end");
            entity.Property(e => e.WindowStart)
                .HasColumnType("DATETIME")
                .HasColumnName("window_start");
            entity.Property(e => e.Service)
                .HasColumnType("VARCHAR")
                .HasColumnName("service");
            entity.Property(e => e.StatusCode)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("status_code");
            entity.Property(e => e.Title)
                .HasColumnType("VARCHAR")
                .HasColumnName("title");
            entity.Property(e => e.UpdatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("updated_at");
        });

        modelBuilder.Entity<CrimeIncident>(entity =>
        {
            entity.ToTable("crime_incidents");

            entity.HasIndex(e => e.Id, "ix_crime_incidents_id");

            entity.HasIndex(e => e.IsAlertDispatched, "ix_crime_incidents_is_alert_dispatched");

            entity.HasIndex(e => e.Timestamp, "ix_crime_incidents_timestamp");

            entity.HasIndex(e => new { e.Timestamp, e.Category, e.DistanceMiles }, "ix_crime_timestamp_category_distance");

            entity.Property(e => e.Id)
                .HasColumnType("VARCHAR")
                .HasColumnName("id");
            entity.Property(e => e.Category)
                .HasColumnType("VARCHAR")
                .HasColumnName("category");
            entity.Property(e => e.DistanceMiles)
                .HasColumnType("FLOAT")
                .HasColumnName("distance_miles");
            entity.Property(e => e.IsAlertDispatched)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_alert_dispatched");
            entity.Property(e => e.Lat)
                .HasColumnType("FLOAT")
                .HasColumnName("lat");
            entity.Property(e => e.Lon)
                .HasColumnType("FLOAT")
                .HasColumnName("lon");
            entity.Property(e => e.RawTitle)
                .HasColumnType("VARCHAR")
                .HasColumnName("raw_title");
            entity.Property(e => e.Severity)
                .HasColumnType("VARCHAR")
                .HasColumnName("severity");
            entity.Property(e => e.Timestamp)
                .HasColumnType("DATETIME")
                .HasColumnName("timestamp");
        });

        modelBuilder.Entity<CveItem>(entity =>
        {
            entity.ToTable("cve_items");

            entity.HasIndex(e => e.CveId, "ix_cve_items_cve_id").IsUnique();

            entity.HasIndex(e => e.DateAdded, "ix_cve_items_date_added");

            entity.HasIndex(e => e.Id, "ix_cve_items_id");

            entity.HasIndex(e => e.Product, "ix_cve_items_product");

            entity.HasIndex(e => e.Vendor, "ix_cve_items_vendor");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.CveId)
                .HasColumnType("VARCHAR")
                .HasColumnName("cve_id");
            entity.Property(e => e.DateAdded)
                .HasColumnType("DATETIME")
                .HasColumnName("date_added");
            entity.Property(e => e.Description).HasColumnName("description");
            entity.Property(e => e.DueDate)
                .HasColumnType("VARCHAR")
                .HasColumnName("due_date");
            entity.Property(e => e.Product)
                .HasColumnType("VARCHAR")
                .HasColumnName("product");
            entity.Property(e => e.RequiredAction).HasColumnName("required_action");
            entity.Property(e => e.Vendor)
                .HasColumnType("VARCHAR")
                .HasColumnName("vendor");
            entity.Property(e => e.VulnerabilityName)
                .HasColumnType("VARCHAR")
                .HasColumnName("vulnerability_name");
        });

        modelBuilder.Entity<DailyBriefing>(entity =>
        {
            entity.ToTable("daily_briefings");

            entity.HasIndex(e => e.Id, "ix_daily_briefings_id");

            entity.HasIndex(e => e.ReportDate, "ix_daily_briefings_report_date").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Content).HasColumnName("content");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.ReportDate)
                .HasColumnType("DATETIME")
                .HasColumnName("report_date");
        });

        modelBuilder.Entity<DashboardMetricHistory>(entity =>
        {
            entity.ToTable("dashboard_metric_history");

            entity.HasIndex(e => e.RecordedHour, "ix_dashboard_metric_history_recorded_hour").IsUnique();

            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.RecordedHour).HasColumnType("DATETIME").HasColumnName("recorded_hour");
            entity.Property(e => e.RssCount).HasColumnName("rss_count").HasDefaultValueSql("0");
            entity.Property(e => e.CveCount).HasColumnName("cve_count").HasDefaultValueSql("0");
            entity.Property(e => e.HazardCount).HasColumnName("hazard_count").HasDefaultValueSql("0");
            entity.Property(e => e.CloudCount).HasColumnName("cloud_count").HasDefaultValueSql("0");
        });

        modelBuilder.Entity<InfrastructureChangeRequest>(entity =>
        {
            entity.ToTable("infrastructure_change_requests");

            entity.HasIndex(e => e.DisplayId, "ix_infrastructure_change_requests_display_id").IsUnique();

            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.DisplayId).HasColumnType("VARCHAR(15)").HasColumnName("display_id");
            entity.Property(e => e.Summary).HasColumnType("TEXT").HasColumnName("summary");
            entity.Property(e => e.Status).HasColumnType("VARCHAR(100)").HasColumnName("status");
            entity.Property(e => e.RiskLevel).HasColumnType("INTEGER").HasColumnName("risk_level");
            entity.Property(e => e.StartAt).HasColumnType("DATETIME").HasColumnName("start_at");
            entity.Property(e => e.EndAt).HasColumnType("DATETIME").HasColumnName("end_at");
            entity.Property(e => e.ImportedAt).HasColumnType("DATETIME").HasColumnName("imported_at");
        });

        modelBuilder.Entity<InfrastructureMop>(entity =>
        {
            entity.ToTable("infrastructure_mops");

            entity.HasIndex(e => e.MopDate, "ix_infrastructure_mops_mop_date");
            entity.HasIndex(e => e.SourceEmailId, "ix_infrastructure_mops_source_email_id").IsUnique();

            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.WorkOrders).HasColumnType("VARCHAR(500)").HasColumnName("work_orders");
            entity.Property(e => e.Summary).HasColumnType("VARCHAR(1000)").HasColumnName("summary");
            entity.Property(e => e.Level).HasColumnType("VARCHAR(10)").HasColumnName("level");
            entity.Property(e => e.MopDate).HasColumnType("DATE").HasColumnName("mop_date");
            entity.Property(e => e.Description).HasColumnType("TEXT").HasColumnName("description");
            entity.Property(e => e.CreatedBy).HasColumnType("VARCHAR(150)").HasColumnName("created_by");
            entity.Property(e => e.CreatedAt).HasColumnType("DATETIME").HasColumnName("created_at");
            entity.Property(e => e.SourceEmailId).HasColumnType("INTEGER").HasColumnName("source_email_id");
        });

        modelBuilder.Entity<InfrastructureStability>(entity =>
        {
            entity.ToTable("infrastructure_stability");

            entity.HasIndex(e => new { e.DeviceId, e.SampledAt }, "ix_infrastructure_stability_device_id_sampled_at").IsUnique();

            entity.HasIndex(e => e.SampledAt, "ix_infrastructure_stability_sampled_at");

            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Metric).HasColumnType("VARCHAR(32)").HasColumnName("metric");
            entity.Property(e => e.DeviceId).HasColumnName("device_id");
            entity.Property(e => e.SampledAt).HasColumnType("DATETIME").HasColumnName("sampled_at");
            entity.Property(e => e.Availability).HasColumnType("FLOAT").HasColumnName("availability");
            entity.Property(e => e.ResponseTimeMs).HasColumnType("FLOAT").HasColumnName("response_time_ms");
            entity.Property(e => e.PacketLoss).HasColumnType("FLOAT").HasColumnName("packet_loss");
            entity.Property(e => e.PercentDown).HasColumnType("FLOAT").HasColumnName("percent_down");

            entity.HasOne(d => d.Device).WithMany(p => p.Samples).HasForeignKey(d => d.DeviceId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<InfrastructureStabilityDevice>(entity =>
        {
            entity.ToTable("infrastructure_stability_devices");

            entity.HasIndex(e => new { e.Metric, e.Node, e.Interface }, "ix_infrastructure_stability_devices_metric_node_interface").IsUnique();

            entity.HasIndex(e => e.Node, "ix_infrastructure_stability_devices_node");

            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Metric).HasColumnType("VARCHAR(32)").HasColumnName("metric");
            entity.Property(e => e.Node).HasColumnType("VARCHAR(255)").HasColumnName("node");
            entity.Property(e => e.Interface).HasColumnType("VARCHAR(255)").HasColumnName("interface");
            entity.Property(e => e.Description).HasColumnType("VARCHAR(255)").HasColumnName("description");
        });

        modelBuilder.Entity<DailyThreatScore>(entity =>
        {
            entity.ToTable("daily_threat_scores");

            entity.HasIndex(e => e.Id, "ix_daily_threat_scores_id");

            entity.HasIndex(e => e.RecordDate, "ix_daily_threat_scores_record_date").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.CyberBaseline)
                .HasColumnType("FLOAT")
                .HasColumnName("cyber_baseline");
            entity.Property(e => e.CyberPoints)
                .HasColumnType("FLOAT")
                .HasColumnName("cyber_points");
            entity.Property(e => e.PhysicalBaseline)
                .HasColumnType("FLOAT")
                .HasColumnName("physical_baseline");
            entity.Property(e => e.PhysicalPoints)
                .HasColumnType("FLOAT")
                .HasColumnName("physical_points");
            entity.Property(e => e.RecordDate)
                .HasColumnType("DATETIME")
                .HasColumnName("record_date");
        });

        modelBuilder.Entity<ElasticEvent>(entity =>
        {
            entity.ToTable("elastic_events");

            entity.HasIndex(e => e.Severity, "ix_elastic_events_severity");

            entity.HasIndex(e => e.Timestamp, "ix_elastic_events_timestamp");

            entity.Property(e => e.Id)
                .HasColumnType("VARCHAR")
                .HasColumnName("id");
            entity.Property(e => e.EventCategory)
                .HasColumnType("VARCHAR")
                .HasColumnName("event_category");
            entity.Property(e => e.IndexName)
                .HasColumnType("VARCHAR")
                .HasColumnName("index_name");
            entity.Property(e => e.Message)
                .HasColumnType("VARCHAR")
                .HasColumnName("message");
            entity.Property(e => e.Severity)
                .HasColumnType("VARCHAR")
                .HasColumnName("severity");
            entity.Property(e => e.SourceIp)
                .HasColumnType("VARCHAR")
                .HasColumnName("source_ip");
            entity.Property(e => e.Timestamp)
                .HasColumnType("DATETIME")
                .HasColumnName("timestamp");
        });

        modelBuilder.Entity<EmailChangeRequest>(entity =>
        {
            entity.ToTable("email_change_requests");

            entity.HasIndex(e => e.Id, "ix_email_change_requests_id");

            entity.HasIndex(e => e.RequestedAt, "ix_email_change_requests_requested_at");

            entity.HasIndex(e => e.RequestedEmailNormalized, "ix_email_change_requests_requested_email_normalized");

            entity.HasIndex(e => e.Status, "ix_email_change_requests_status");

            entity.HasIndex(e => e.UserId, "ix_email_change_requests_user_id");

            entity.HasIndex(e => new { e.UserId, e.Status }, "ix_email_change_requests_user_status");

            entity.HasIndex(e => e.VerificationTokenHash, "ix_email_change_requests_verification_token_hash").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.DecisionReason).HasColumnName("decision_reason");
            entity.Property(e => e.RequestedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("requested_at");
            entity.Property(e => e.RequestedEmail)
                .HasColumnType("VARCHAR(254)")
                .HasColumnName("requested_email");
            entity.Property(e => e.RequestedEmailNormalized)
                .HasColumnType("VARCHAR(254)")
                .HasColumnName("requested_email_normalized");
            entity.Property(e => e.ReviewedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("reviewed_at");
            entity.Property(e => e.ReviewedById).HasColumnName("reviewed_by_id");
            entity.Property(e => e.Status)
                .HasColumnType("VARCHAR(32)")
                .HasColumnName("status");
            entity.Property(e => e.UserId).HasColumnName("user_id");
            entity.Property(e => e.VerificationExpiresAt)
                .HasColumnType("DATETIME")
                .HasColumnName("verification_expires_at");
            entity.Property(e => e.VerificationTokenHash)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("verification_token_hash");
            entity.Property(e => e.VerifiedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("verified_at");

            entity.HasOne(d => d.ReviewedBy).WithMany(p => p.EmailChangeRequestReviewedBies).HasForeignKey(d => d.ReviewedById);

            entity.HasOne(d => d.User).WithMany(p => p.EmailChangeRequestUsers)
                .HasForeignKey(d => d.UserId)
                .OnDelete(DeleteBehavior.ClientSetNull);
        });

        modelBuilder.Entity<ExtractedIoc>(entity =>
        {
            entity.ToTable("extracted_iocs");

            entity.HasIndex(e => e.ArticleId, "ix_extracted_iocs_article_id");

            entity.HasIndex(e => e.DetectedAt, "ix_extracted_iocs_detected_at");

            entity.HasIndex(e => e.Id, "ix_extracted_iocs_id");

            entity.HasIndex(e => e.IndicatorType, "ix_extracted_iocs_indicator_type");

            entity.HasIndex(e => e.IndicatorValue, "ix_extracted_iocs_indicator_value");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.ArticleId).HasColumnName("article_id");
            entity.Property(e => e.Context).HasColumnName("context");
            entity.Property(e => e.DetectedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("detected_at");
            entity.Property(e => e.IndicatorType)
                .HasColumnType("VARCHAR")
                .HasColumnName("indicator_type");
            entity.Property(e => e.IndicatorValue)
                .HasColumnType("VARCHAR")
                .HasColumnName("indicator_value");
        });

        modelBuilder.Entity<FailedLoginAttempt>(entity =>
        {
            entity.ToTable("failed_login_attempts");

            entity.HasIndex(e => e.AttemptedAt, "ix_failed_login_attempts_attempted_at");

            entity.HasIndex(e => e.Id, "ix_failed_login_attempts_id");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.AttemptedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("attempted_at");
            entity.Property(e => e.SourceIp)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("source_ip");
            entity.Property(e => e.Username)
                .HasColumnType("VARCHAR(128)")
                .HasColumnName("username");
        });

        modelBuilder.Entity<FeedSource>(entity =>
        {
            entity.ToTable("feed_sources");

            entity.HasIndex(e => e.Id, "ix_feed_sources_id");

            entity.HasIndex(e => e.Url, "ix_feed_sources_url").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.IsActive)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_active");
            entity.Property(e => e.Name)
                .HasColumnType("VARCHAR")
                .HasColumnName("name");
            entity.Property(e => e.Url)
                .HasColumnType("VARCHAR")
                .HasColumnName("url");
            entity.Property(e => e.ReliabilityTier)
                .IsRequired()
                .HasDefaultValue("unknown")
                .HasColumnType("TEXT")
                .HasColumnName("reliability_tier");
        });

        modelBuilder.Entity<ThreatSourceSyncState>(entity =>
        {
            entity.ToTable("threat_source_sync_state", table =>
            {
                table.HasCheckConstraint("ck_threat_source_sync_state_source_key", "length(source_key) BETWEEN 1 AND 128");
                table.HasCheckConstraint("ck_threat_source_sync_state_source_kind", "source_kind IN ('rss_feed', 'cisa_kev', 'crime')");
                table.HasCheckConstraint("ck_threat_source_sync_state_failure_kind", "last_failure_kind IS NULL OR last_failure_kind IN ('timeout', 'transport', 'http', 'parse', 'provider')");
                table.HasCheckConstraint("ck_threat_source_sync_state_http_status", "last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599");
                table.HasCheckConstraint("ck_threat_source_sync_state_duration", "last_duration_ms IS NULL OR last_duration_ms >= 0");
                table.HasCheckConstraint("ck_threat_source_sync_state_items_seen", "items_seen IS NULL OR items_seen >= 0");
                table.HasCheckConstraint("ck_threat_source_sync_state_items_added", "items_added IS NULL OR items_added >= 0");
            });

            entity.HasKey(e => e.SourceKey);

            entity.Property(e => e.SourceKey)
                .HasMaxLength(128)
                .HasColumnType("TEXT")
                .HasColumnName("source_key");
            entity.Property(e => e.SourceKind)
                .IsRequired()
                .HasMaxLength(16)
                .HasColumnType("TEXT")
                .HasColumnName("source_kind");
            entity.Property(e => e.LastAttemptAt)
                .IsRequired()
                .HasColumnType("DATETIME")
                .HasColumnName("last_attempt_at");
            entity.Property(e => e.LastSuccessAt)
                .HasColumnType("DATETIME")
                .HasColumnName("last_success_at");
            entity.Property(e => e.LastFailureKind)
                .HasMaxLength(16)
                .HasColumnType("TEXT")
                .HasColumnName("last_failure_kind");
            entity.Property(e => e.LastHttpStatus).HasColumnName("last_http_status");
            entity.Property(e => e.LastDurationMs).HasColumnName("last_duration_ms");
            entity.Property(e => e.ItemsSeen).HasColumnName("items_seen");
            entity.Property(e => e.ItemsAdded).HasColumnName("items_added");
        });

        // Resource Management (hand-written, after the Alembic baseline). The CHECK constraints mirror
        // the rules ResourceCommands enforces; see Documentation/DATABASE_SCHEMA.md.
        modelBuilder.Entity<Equipment>(entity =>
        {
            entity.ToTable("equipment", table =>
            {
                table.HasCheckConstraint("ck_equipment_status",
                    "status IN ('READY', 'DEPLOYED', 'MAINTENANCE', 'FAILED', 'UNAVAILABLE')");
                table.HasCheckConstraint("ck_equipment_location_kind",
                    "location_kind IN ('CAMPUS', 'SITE', 'TECH', 'OFFSITE')");
                table.HasCheckConstraint("ck_equipment_location_target",
                    "(location_kind = 'SITE') = (site_id IS NOT NULL) AND (location_kind = 'TECH') = (tech_id IS NOT NULL) "
                    + "AND (location_kind = 'OFFSITE') = (offsite_custodian IS NOT NULL)");
                table.HasCheckConstraint("ck_equipment_maintenance_location",
                    "status <> 'MAINTENANCE' OR location_kind IN ('CAMPUS', 'OFFSITE') OR is_permanent = 1");
                table.HasCheckConstraint("ck_equipment_permanent_site", "is_permanent = 0 OR location_kind = 'SITE'");
                table.HasCheckConstraint("ck_equipment_deployed_location",
                    "status <> 'DEPLOYED' OR location_kind IN ('SITE', 'TECH')");
                table.HasCheckConstraint("ck_equipment_unavailable_location",
                    "status <> 'UNAVAILABLE' OR location_kind = 'OFFSITE'");
            });

            entity.HasIndex(e => e.SiteId, "ix_equipment_site_id");
            entity.HasIndex(e => e.TechId, "ix_equipment_tech_id");
            entity.HasIndex(e => e.Category, "ix_equipment_category");

            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Name).HasColumnType("VARCHAR(128)").HasColumnName("name");
            entity.Property(e => e.Category).HasColumnType("VARCHAR(32)").HasColumnName("category");
            entity.Property(e => e.Status).HasColumnType("VARCHAR(16)").HasColumnName("status");
            entity.Property(e => e.StatusDescription).HasColumnType("TEXT").HasColumnName("status_description");
            entity.Property(e => e.LocationKind).HasColumnType("VARCHAR(16)").HasColumnName("location_kind");
            entity.Property(e => e.SiteId).HasColumnName("site_id");
            entity.Property(e => e.TechId).HasColumnName("tech_id");
            entity.Property(e => e.OffsiteCustodian).HasColumnType("VARCHAR(255)").HasColumnName("offsite_custodian");
            entity.Property(e => e.IsPermanent).HasColumnType("BOOLEAN").HasColumnName("is_permanent");
            entity.Property(e => e.CreatedAt).HasColumnType("DATETIME").HasColumnName("created_at");
            entity.Property(e => e.UpdatedAt).HasColumnType("DATETIME").HasColumnName("updated_at");
            entity.Property(e => e.UpdatedBy).HasColumnType("VARCHAR").HasColumnName("updated_by");

            entity.HasOne(d => d.Site).WithMany().HasForeignKey(d => d.SiteId).OnDelete(DeleteBehavior.Restrict);
            entity.HasOne(d => d.Tech).WithMany(p => p.Equipment).HasForeignKey(d => d.TechId).OnDelete(DeleteBehavior.Restrict);
            // Equipment types are data, not a CHECK: a type in use cannot be deleted.
            entity.HasOne(d => d.CategoryNavigation).WithMany().HasForeignKey(d => d.Category).OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<EquipmentCategory>(entity =>
        {
            entity.ToTable("equipment_categories");
            entity.HasKey(e => e.Key);
            entity.Property(e => e.Key).HasColumnType("VARCHAR(32)").HasColumnName("key");
            entity.Property(e => e.Label).HasColumnType("VARCHAR(64)").HasColumnName("label");
            entity.Property(e => e.SortOrder).HasColumnName("sort_order");
        });

        modelBuilder.Entity<Personnel>(entity =>
        {
            entity.ToTable("personnel", table =>
            {
                table.HasCheckConstraint("ck_personnel_status",
                    "status IN ('AVAILABLE', 'EN_ROUTE', 'COMMITTED', 'OFF_DUTY')");
                table.HasCheckConstraint("ck_personnel_site_kind", "site_kind IN ('CAMPUS', 'SITE', 'REMOTE')");
                table.HasCheckConstraint("ck_personnel_site_target", "(site_kind = 'SITE') = (site_id IS NOT NULL)");
            });

            entity.HasIndex(e => e.SiteId, "ix_personnel_site_id");

            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Name).HasColumnType("VARCHAR(128)").HasColumnName("name");
            entity.Property(e => e.Email).HasColumnType("VARCHAR(254)").HasColumnName("email");
            entity.Property(e => e.Phone).HasColumnType("VARCHAR(64)").HasColumnName("phone");
            entity.Property(e => e.Status).HasColumnType("VARCHAR(16)").HasColumnName("status");
            entity.Property(e => e.SiteKind).HasColumnType("VARCHAR(16)").HasColumnName("site_kind");
            entity.Property(e => e.SiteId).HasColumnName("site_id");
            entity.Property(e => e.OffDutyUntilUtc).HasColumnType("DATETIME").HasColumnName("off_duty_until");
            entity.Property(e => e.CreatedAt).HasColumnType("DATETIME").HasColumnName("created_at");
            entity.Property(e => e.UpdatedAt).HasColumnType("DATETIME").HasColumnName("updated_at");
            entity.Property(e => e.UpdatedBy).HasColumnType("VARCHAR").HasColumnName("updated_by");

            entity.HasOne(d => d.Site).WithMany().HasForeignKey(d => d.SiteId).OnDelete(DeleteBehavior.Restrict);
        });

        // The operator's Resource Allocation site status, kept apart from AIOps site health. Deleting a site deletes its status.
        modelBuilder.Entity<ResourceSiteStatus>(entity =>
        {
            entity.ToTable("resource_site_statuses", table =>
                table.HasCheckConstraint("ck_resource_site_statuses_status", "status IN ('DOWN', 'GOOD', 'DEGRADED')"));

            entity.HasKey(e => e.SiteId);

            entity.Property(e => e.SiteId).ValueGeneratedNever().HasColumnName("site_id");
            entity.Property(e => e.Status).HasColumnType("VARCHAR(16)").HasColumnName("status");
            entity.Property(e => e.Note).HasColumnType("VARCHAR(500)").HasColumnName("note");
            entity.Property(e => e.UpdatedAt).HasColumnType("DATETIME").HasColumnName("updated_at");
            entity.Property(e => e.UpdatedBy).HasColumnType("VARCHAR").HasColumnName("updated_by");

            entity.HasOne(d => d.Site).WithOne().HasForeignKey<ResourceSiteStatus>(d => d.SiteId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<FiberEmailContact>(entity =>
        {
            entity.ToTable("fiber_email_contacts");

            entity.HasIndex(e => e.Id, "ix_fiber_email_contacts_id").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Company)
                .HasColumnType("VARCHAR(200)")
                .HasColumnName("company");
            entity.Property(e => e.Email)
                .HasColumnType("VARCHAR(254)")
                .HasColumnName("email");
            entity.Property(e => e.Name)
                .HasColumnType("VARCHAR(128)")
                .HasColumnName("name");
            entity.Property(e => e.Phone)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("phone");
            entity.Property(e => e.SortOrder).HasColumnName("sort_order");
        });

        modelBuilder.Entity<GeojsonCache>(entity =>
        {
            entity.HasKey(e => e.FeedName);

            entity.ToTable("geojson_cache");

            entity.HasIndex(e => e.FeedName, "ix_geojson_cache_feed_name");

            entity.Property(e => e.FeedName)
                .HasColumnType("VARCHAR")
                .HasColumnName("feed_name");
            entity.Property(e => e.CoverageSummary)
                .HasColumnType("JSON")
                .HasColumnName("coverage_summary");
            entity.Property(e => e.Data)
                .HasColumnType("JSON")
                .HasColumnName("data");
            entity.Property(e => e.Etag)
                .HasColumnType("VARCHAR(512)")
                .HasColumnName("etag");
            entity.Property(e => e.FeatureCount).HasColumnName("feature_count");
            entity.Property(e => e.LastAttemptAt)
                .HasColumnType("DATETIME")
                .HasColumnName("last_attempt_at");
            entity.Property(e => e.LastDurationMs).HasColumnName("last_duration_ms");
            entity.Property(e => e.LastError).HasColumnName("last_error");
            entity.Property(e => e.LastHttpStatus).HasColumnName("last_http_status");
            entity.Property(e => e.LastModified)
                .HasColumnType("VARCHAR(128)")
                .HasColumnName("last_modified");
            entity.Property(e => e.LastSuccessAt)
                .HasColumnType("DATETIME")
                .HasColumnName("last_success_at");
            entity.Property(e => e.RetryAfterAt)
                .HasColumnType("DATETIME")
                .HasColumnName("retry_after_at");
            entity.Property(e => e.UpdatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("updated_at");
        });

        modelBuilder.Entity<HardwareAsset>(entity =>
        {
            entity.ToTable("hardware_assets");

            entity.HasIndex(e => e.AssetName, "ix_hardware_assets_asset_name");

            entity.HasIndex(e => e.Id, "ix_hardware_assets_id");

            entity.HasIndex(e => e.IpAddress, "ix_hardware_assets_ip_address");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.AssetName)
                .HasColumnType("VARCHAR")
                .HasColumnName("asset_name");
            entity.Property(e => e.CriticalInstances).HasColumnName("critical_instances");
            entity.Property(e => e.CriticalVulnerabilities).HasColumnName("critical_vulnerabilities");
            entity.Property(e => e.ExploitCount).HasColumnName("exploit_count");
            entity.Property(e => e.HostType)
                .HasColumnType("VARCHAR")
                .HasColumnName("host_type");
            entity.Property(e => e.Instances).HasColumnName("instances");
            entity.Property(e => e.IpAddress)
                .HasColumnType("VARCHAR")
                .HasColumnName("ip_address");
            entity.Property(e => e.IpAddresses).HasColumnName("ip_addresses");
            entity.Property(e => e.LastUpdated)
                .HasColumnType("DATETIME")
                .HasColumnName("last_updated");
            entity.Property(e => e.MalwareCount).HasColumnName("malware_count");
            entity.Property(e => e.ModerateInstances).HasColumnName("moderate_instances");
            entity.Property(e => e.ModerateVulnerabilities).HasColumnName("moderate_vulnerabilities");
            entity.Property(e => e.OperatingSystem)
                .HasColumnType("VARCHAR")
                .HasColumnName("operating_system");
            entity.Property(e => e.OsArchitecture)
                .HasColumnType("VARCHAR")
                .HasColumnName("os_architecture");
            entity.Property(e => e.OsFamily)
                .HasColumnType("VARCHAR")
                .HasColumnName("os_family");
            entity.Property(e => e.OsProduct)
                .HasColumnType("VARCHAR")
                .HasColumnName("os_product");
            entity.Property(e => e.OsVendor)
                .HasColumnType("VARCHAR")
                .HasColumnName("os_vendor");
            entity.Property(e => e.OsVersion)
                .HasColumnType("VARCHAR")
                .HasColumnName("os_version");
            entity.Property(e => e.RawRiskScore)
                .HasColumnType("FLOAT")
                .HasColumnName("raw_risk_score");
            entity.Property(e => e.RiskScore)
                .HasColumnType("FLOAT")
                .HasColumnName("risk_score");
            entity.Property(e => e.SevereInstances).HasColumnName("severe_instances");
            entity.Property(e => e.SevereVulnerabilities).HasColumnName("severe_vulnerabilities");
            entity.Property(e => e.Vulnerabilities).HasColumnName("vulnerabilities");
        });

        modelBuilder.Entity<InternalRiskSnapshot>(entity =>
        {
            entity.ToTable("internal_risk_snapshots");

            entity.HasIndex(e => e.Id, "ix_internal_risk_snapshots_id");

            entity.HasIndex(e => e.Timestamp, "ix_internal_risk_snapshots_timestamp");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.CriticalOsintHits).HasColumnName("critical_osint_hits");
            entity.Property(e => e.HwDataJson).HasColumnName("hw_data_json");
            entity.Property(e => e.RiskLevel)
                .HasColumnType("VARCHAR")
                .HasColumnName("risk_level");
            entity.Property(e => e.Score)
                .HasColumnType("FLOAT")
                .HasColumnName("score");
            entity.Property(e => e.SwDataJson).HasColumnName("sw_data_json");
            entity.Property(e => e.ScoringDetailsJson)
                .HasColumnType("TEXT")
                .HasColumnName("scoring_details_json");
            entity.Property(e => e.Timestamp)
                .HasColumnType("DATETIME")
                .HasColumnName("timestamp");
            entity.Property(e => e.TotalAssets).HasColumnName("total_assets");
            entity.Property(e => e.TotalOsintHits).HasColumnName("total_osint_hits");
        });

        modelBuilder.Entity<Keyword>(entity =>
        {
            entity.ToTable("keywords");

            entity.HasIndex(e => e.Id, "ix_keywords_id");

            entity.HasIndex(e => e.Word, "ix_keywords_word").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Weight).HasColumnName("weight");
            entity.Property(e => e.Word)
                .HasColumnType("VARCHAR")
                .HasColumnName("word");
        });

        modelBuilder.Entity<Microsoft365StatusState>(entity =>
        {
            entity.ToTable("microsoft_365_status_state");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.LastAttemptAt)
                .HasColumnType("DATETIME")
                .HasColumnName("last_attempt_at");
            entity.Property(e => e.LastDurationMs).HasColumnName("last_duration_ms");
            entity.Property(e => e.LastError)
                .HasColumnType("VARCHAR(500)")
                .HasColumnName("last_error");
            entity.Property(e => e.LastHttpStatus).HasColumnName("last_http_status");
            entity.Property(e => e.LastSuccessAt)
                .HasColumnType("DATETIME")
                .HasColumnName("last_success_at");
        });

        modelBuilder.Entity<MonitoredLocation>(entity =>
        {
            entity.ToTable("monitored_locations");

            entity.HasIndex(e => e.District, "ix_monitored_locations_district");

            entity.HasIndex(e => e.Id, "ix_monitored_locations_id");

            entity.HasIndex(e => e.LocType, "ix_monitored_locations_loc_type");

            entity.HasIndex(e => e.Name, "ix_monitored_locations_name").IsUnique();

            entity.HasIndex(e => e.Priority, "ix_monitored_locations_priority");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.CurrentSpcRisk)
                .HasColumnType("VARCHAR")
                .HasColumnName("current_spc_risk");
            entity.Property(e => e.District)
                .HasColumnType("VARCHAR")
                .HasColumnName("district");
            entity.Property(e => e.LastAutoDispatch)
                .HasColumnType("DATETIME")
                .HasColumnName("last_auto_dispatch");
            entity.Property(e => e.LastAutoTicket)
                .HasColumnType("DATETIME")
                .HasColumnName("last_auto_ticket");
            entity.Property(e => e.LastEscalationDispatch)
                .HasColumnType("DATETIME")
                .HasColumnName("last_escalation_dispatch");
            entity.Property(e => e.LastEscalationTicket)
                .HasColumnType("DATETIME")
                .HasColumnName("last_escalation_ticket");
            entity.Property(e => e.LastUpdated)
                .HasColumnType("DATETIME")
                .HasColumnName("last_updated");
            entity.Property(e => e.Lat)
                .HasColumnType("FLOAT")
                .HasColumnName("lat");
            entity.Property(e => e.LocType)
                .HasColumnType("VARCHAR")
                .HasColumnName("loc_type");
            entity.Property(e => e.Lon)
                .HasColumnType("FLOAT")
                .HasColumnName("lon");
            entity.Property(e => e.MaintenanceEtr)
                .HasColumnType("DATETIME")
                .HasColumnName("maintenance_etr");
            entity.Property(e => e.MaintenanceReason).HasColumnName("maintenance_reason");
            entity.Property(e => e.Name)
                .HasColumnType("VARCHAR")
                .HasColumnName("name");
            entity.Property(e => e.Priority)
                .HasColumnType("VARCHAR")
                .HasColumnName("priority");
            entity.Property(e => e.StatusModifiedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("status_modified_at");
            entity.Property(e => e.StatusModifiedBy)
                .HasColumnType("VARCHAR")
                .HasColumnName("status_modified_by");
            entity.Property(e => e.UnderMaintenance)
                .HasColumnType("BOOLEAN")
                .HasColumnName("under_maintenance");
        });

        modelBuilder.Entity<MonitoredLocationContact>(entity =>
        {
            entity.ToTable("monitored_location_contacts");

            entity.HasIndex(e => e.MonitoredLocationId, "ix_monitored_location_contacts_monitored_location_id");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Email)
                .HasColumnType("VARCHAR(254)")
                .HasColumnName("email");
            entity.Property(e => e.MonitoredLocationId).HasColumnName("monitored_location_id");
            entity.Property(e => e.Name)
                .HasColumnType("VARCHAR(128)")
                .HasColumnName("name");
            entity.Property(e => e.Phone)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("phone");
            entity.Property(e => e.SortOrder).HasColumnName("sort_order");

            entity.HasOne(d => d.MonitoredLocation).WithMany(p => p.MonitoredLocationContacts).HasForeignKey(d => d.MonitoredLocationId);
        });

        modelBuilder.Entity<NetworkOrderCircuit>(entity =>
        {
            entity.ToTable("network_order_circuits");

            entity.HasIndex(e => e.Id, "ix_network_order_circuits_id").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.ALocation)
                .HasColumnType("VARCHAR(250)")
                .HasColumnName("a_location");
            entity.Property(e => e.AssociatedCircuitNetworkOrderIds)
                .HasDefaultValue("[]")
                .HasColumnType("JSON")
                .HasColumnName("associated_circuit_network_order_ids");
            entity.Property(e => e.CircuitNetworkOrderId)
                .HasColumnType("VARCHAR(200)")
                .HasColumnName("circuit_network_order_id");
            entity.Property(e => e.Company)
                .HasColumnType("VARCHAR(200)")
                .HasColumnName("company");
            entity.Property(e => e.SortOrder).HasColumnName("sort_order");
            entity.Property(e => e.ZLocation)
                .HasColumnType("VARCHAR(250)")
                .HasColumnName("z_location");
        });

        modelBuilder.Entity<NodeAlias>(entity =>
        {
            entity.ToTable("node_aliases");

            entity.HasIndex(e => e.Id, "ix_node_aliases_id");

            entity.HasIndex(e => e.NodePattern, "ix_node_aliases_node_pattern");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.ConfidenceScore)
                .HasColumnType("FLOAT")
                .HasColumnName("confidence_score");
            entity.Property(e => e.IsVerified)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_verified");
            entity.Property(e => e.MappedLocationName)
                .HasColumnType("VARCHAR")
                .HasColumnName("mapped_location_name");
            entity.Property(e => e.NodePattern)
                .HasColumnType("VARCHAR")
                .HasColumnName("node_pattern");
        });

        modelBuilder.Entity<OnpageEmailContact>(entity =>
        {
            entity.ToTable("onpage_email_contacts");

            entity.HasIndex(e => e.Id, "ix_onpage_email_contacts_id").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Department)
                .HasColumnType("VARCHAR(128)")
                .HasColumnName("department");
            entity.Property(e => e.Email)
                .HasColumnType("VARCHAR(254)")
                .HasColumnName("email");
            entity.Property(e => e.SortOrder).HasColumnName("sort_order");
        });

        modelBuilder.Entity<OperationalEmail>(entity =>
        {
            entity.ToTable("operational_emails");

            entity.HasIndex(e => e.CreatedAt, "ix_operational_emails_created_at");

            entity.HasIndex(e => e.CreatedByUserId, "ix_operational_emails_created_by_user_id");

            entity.HasIndex(e => new { e.Status, e.NextRunAt }, "ix_operational_emails_due");

            entity.HasIndex(e => e.GroupId, "ix_operational_emails_group_id");

            entity.HasIndex(e => e.Id, "ix_operational_emails_id").IsUnique();

            entity.HasIndex(e => e.NextRunAt, "ix_operational_emails_next_run_at");

            entity.HasIndex(e => e.ParentEmailId, "ix_operational_emails_parent_email_id");

            entity.HasIndex(e => e.ScheduleType, "ix_operational_emails_schedule_type");

            entity.HasIndex(e => e.SignatureId, "ix_operational_emails_signature_id");

            entity.HasIndex(e => e.Status, "ix_operational_emails_status");

            entity.HasIndex(e => e.TemplateKey, "ix_operational_emails_template_key");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.BccCopyOnly)
                .HasColumnType("BOOLEAN")
                .HasColumnName("bcc_copy_only");
            entity.Property(e => e.BccRecipients)
                .HasColumnType("JSON")
                .HasColumnName("bcc_recipients");
            entity.Property(e => e.Body).HasColumnName("body");
            entity.Property(e => e.CcRecipients)
                .HasColumnType("JSON")
                .HasColumnName("cc_recipients");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.CreatedByUserId).HasColumnName("created_by_user_id");
            entity.Property(e => e.FieldsJson)
                .HasColumnType("JSON")
                .HasColumnName("fields_json");
            entity.Property(e => e.GroupCompany)
                .HasColumnType("VARCHAR(200)")
                .HasColumnName("group_company");
            entity.Property(e => e.GroupId)
                .HasColumnType("VARCHAR(36)")
                .HasColumnName("group_id");
            entity.Property(e => e.LastError).HasColumnName("last_error");
            entity.Property(e => e.LastSentAt)
                .HasColumnType("DATETIME")
                .HasColumnName("last_sent_at");
            entity.Property(e => e.NextRunAt)
                .HasColumnType("DATETIME")
                .HasColumnName("next_run_at");
            entity.Property(e => e.ParentEmailId).HasColumnName("parent_email_id");
            entity.Property(e => e.ProcessingStartedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("processing_started_at");
            entity.Property(e => e.RecurrenceTime)
                .HasColumnType("VARCHAR(5)")
                .HasColumnName("recurrence_time");
            entity.Property(e => e.RecurrenceWeekday).HasColumnName("recurrence_weekday");
            entity.Property(e => e.ScheduleType)
                .HasColumnType("VARCHAR(16)")
                .HasColumnName("schedule_type");
            entity.Property(e => e.ScheduledAt)
                .HasColumnType("DATETIME")
                .HasColumnName("scheduled_at");
            entity.Property(e => e.SignatureContent).HasColumnName("signature_content");
            entity.Property(e => e.SignatureId).HasColumnName("signature_id");
            entity.Property(e => e.SignatureName)
                .HasColumnType("VARCHAR(100)")
                .HasColumnName("signature_name");
            entity.Property(e => e.Status)
                .HasColumnType("VARCHAR(24)")
                .HasColumnName("status");
            entity.Property(e => e.Subject)
                .HasColumnType("VARCHAR(500)")
                .HasColumnName("subject");
            entity.Property(e => e.TemplateKey)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("template_key");
            entity.Property(e => e.Timezone)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("timezone");
            entity.Property(e => e.ToRecipients)
                .HasColumnType("JSON")
                .HasColumnName("to_recipients");
            entity.Property(e => e.UpdatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("updated_at");

            entity.HasOne(d => d.CreatedByUser).WithMany(p => p.OperationalEmails).HasForeignKey(d => d.CreatedByUserId);

            entity.HasOne(d => d.ParentEmail).WithMany(p => p.InverseParentEmail).HasForeignKey(d => d.ParentEmailId);

            entity.HasOne(d => d.Signature).WithMany(p => p.OperationalEmails).HasForeignKey(d => d.SignatureId);
        });

        modelBuilder.Entity<OperationalEmailAttachment>(entity =>
        {
            entity.ToTable("operational_email_attachments");

            entity.HasIndex(e => e.Id, "ix_operational_email_attachments_id").IsUnique();

            entity.HasIndex(e => e.OperationalEmailId, "ix_operational_email_attachments_operational_email_id");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Content).HasColumnName("content");
            entity.Property(e => e.ContentType)
                .HasColumnType("VARCHAR(100)")
                .HasColumnName("content_type");
            entity.Property(e => e.Filename)
                .HasColumnType("VARCHAR(120)")
                .HasColumnName("filename");
            entity.Property(e => e.OperationalEmailId).HasColumnName("operational_email_id");
            entity.Property(e => e.SizeBytes).HasColumnName("size_bytes");

            entity.HasOne(d => d.OperationalEmail).WithMany(p => p.OperationalEmailAttachments).HasForeignKey(d => d.OperationalEmailId);
        });

        modelBuilder.Entity<OperationalEmailDelivery>(entity =>
        {
            entity.ToTable("operational_email_deliveries");

            entity.HasIndex(e => e.AttemptedAt, "ix_operational_email_deliveries_attempted_at");

            entity.HasIndex(e => e.Id, "ix_operational_email_deliveries_id").IsUnique();

            entity.HasIndex(e => e.OperationalEmailId, "ix_operational_email_deliveries_operational_email_id");

            entity.HasIndex(e => e.SentAt, "ix_operational_email_deliveries_sent_at");

            entity.HasIndex(e => e.SignatureId, "ix_operational_email_deliveries_signature_id");

            entity.HasIndex(e => e.Status, "ix_operational_email_deliveries_status");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.AttachmentNames)
                .HasColumnType("JSON")
                .HasColumnName("attachment_names");
            entity.Property(e => e.AttemptedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("attempted_at");
            entity.Property(e => e.BccRecipients)
                .HasColumnType("JSON")
                .HasColumnName("bcc_recipients");
            entity.Property(e => e.Body).HasColumnName("body");
            entity.Property(e => e.CcRecipients)
                .HasColumnType("JSON")
                .HasColumnName("cc_recipients");
            entity.Property(e => e.ErrorMessage).HasColumnName("error_message");
            entity.Property(e => e.FieldsJson)
                .HasColumnType("JSON")
                .HasColumnName("fields_json");
            entity.Property(e => e.OperationalEmailId).HasColumnName("operational_email_id");
            entity.Property(e => e.SenderAddress)
                .HasColumnType("VARCHAR(254)")
                .HasColumnName("sender_address");
            entity.Property(e => e.SentAt)
                .HasColumnType("DATETIME")
                .HasColumnName("sent_at");
            entity.Property(e => e.SignatureId).HasColumnName("signature_id");
            entity.Property(e => e.SignatureName)
                .HasColumnType("VARCHAR(100)")
                .HasColumnName("signature_name");
            entity.Property(e => e.SmtpProvider)
                .HasColumnType("VARCHAR(16)")
                .HasColumnName("smtp_provider");
            entity.Property(e => e.Status)
                .HasColumnType("VARCHAR(16)")
                .HasColumnName("status");
            entity.Property(e => e.Subject)
                .HasColumnType("VARCHAR(500)")
                .HasColumnName("subject");
            entity.Property(e => e.ToRecipients)
                .HasColumnType("JSON")
                .HasColumnName("to_recipients");

            entity.HasOne(d => d.OperationalEmail).WithMany(p => p.OperationalEmailDeliveries).HasForeignKey(d => d.OperationalEmailId);

            entity.HasOne(d => d.Signature).WithMany(p => p.OperationalEmailDeliveries).HasForeignKey(d => d.SignatureId);
        });

        modelBuilder.Entity<OperationalEmailSignature>(entity =>
        {
            entity.ToTable("operational_email_signatures");

            entity.HasIndex(e => e.Name, "IX_operational_email_signatures_name").IsUnique();

            entity.HasIndex(e => e.Id, "ix_operational_email_signatures_id").IsUnique();

            entity.HasIndex(e => e.IsActive, "ix_operational_email_signatures_is_active");

            entity.HasIndex(e => e.IsDefault, "ix_operational_email_signatures_is_default");

            entity.HasIndex(e => e.Name, "ix_operational_email_signatures_name").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Content).HasColumnName("content");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.CreatedByUserId).HasColumnName("created_by_user_id");
            entity.Property(e => e.IsActive)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_active");
            entity.Property(e => e.IsDefault)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_default");
            entity.Property(e => e.Name)
                .HasColumnType("VARCHAR(100)")
                .HasColumnName("name");
            entity.Property(e => e.UpdatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("updated_at");
            entity.Property(e => e.UpdatedByUserId).HasColumnName("updated_by_user_id");

            entity.HasOne(d => d.CreatedByUser).WithMany(p => p.OperationalEmailSignatureCreatedByUsers).HasForeignKey(d => d.CreatedByUserId);

            entity.HasOne(d => d.UpdatedByUser).WithMany(p => p.OperationalEmailSignatureUpdatedByUsers).HasForeignKey(d => d.UpdatedByUserId);
        });

        modelBuilder.Entity<OperationalEmailTemplate>(entity =>
        {
            entity.ToTable("operational_email_templates");

            entity.HasIndex(e => e.TemplateKey, "IX_operational_email_templates_template_key").IsUnique();

            entity.HasIndex(e => e.Id, "ix_operational_email_templates_id").IsUnique();

            entity.HasIndex(e => e.TemplateKey, "ix_operational_email_templates_template_key").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.DefaultBcc).HasColumnName("default_bcc");
            entity.Property(e => e.DefaultBody).HasColumnName("default_body");
            entity.Property(e => e.DefaultCc).HasColumnName("default_cc");
            entity.Property(e => e.DefaultSubject)
                .HasColumnType("VARCHAR(500)")
                .HasColumnName("default_subject");
            entity.Property(e => e.DefaultTo).HasColumnName("default_to");
            entity.Property(e => e.Description).HasColumnName("description");
            entity.Property(e => e.Label)
                .HasColumnType("VARCHAR(128)")
                .HasColumnName("label");
            entity.Property(e => e.TemplateKey)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("template_key");
            entity.Property(e => e.UpdatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("updated_at");
            entity.Property(e => e.UpdatedByUserId).HasColumnName("updated_by_user_id");

            entity.HasOne(d => d.UpdatedByUser).WithMany(p => p.OperationalEmailTemplates).HasForeignKey(d => d.UpdatedByUserId);
        });

        modelBuilder.Entity<PasswordResetRequest>(entity =>
        {
            entity.ToTable("password_reset_requests");

            entity.HasIndex(e => e.Id, "ix_password_reset_requests_id");

            entity.HasIndex(e => e.IdentifierHash, "ix_password_reset_requests_identifier_hash");

            entity.HasIndex(e => new { e.RequesterIp, e.RequestedAt }, "ix_password_reset_requests_ip_time");

            entity.HasIndex(e => e.RequestedAt, "ix_password_reset_requests_requested_at");

            entity.HasIndex(e => e.RequesterIp, "ix_password_reset_requests_requester_ip");

            entity.HasIndex(e => e.Status, "ix_password_reset_requests_status");

            entity.HasIndex(e => e.UserId, "ix_password_reset_requests_user_id");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.DecisionReason).HasColumnName("decision_reason");
            entity.Property(e => e.IdentifierHash)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("identifier_hash");
            entity.Property(e => e.RequestedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("requested_at");
            entity.Property(e => e.RequesterIp)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("requester_ip");
            entity.Property(e => e.ResetEmailSentAt)
                .HasColumnType("DATETIME")
                .HasColumnName("reset_email_sent_at");
            entity.Property(e => e.ReviewedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("reviewed_at");
            entity.Property(e => e.ReviewedById).HasColumnName("reviewed_by_id");
            entity.Property(e => e.Status)
                .HasColumnType("VARCHAR(32)")
                .HasColumnName("status");
            entity.Property(e => e.UserId).HasColumnName("user_id");

            entity.HasOne(d => d.ReviewedBy).WithMany(p => p.PasswordResetRequestReviewedBies).HasForeignKey(d => d.ReviewedById);

            entity.HasOne(d => d.User).WithMany(p => p.PasswordResetRequestUsers).HasForeignKey(d => d.UserId);
        });

        modelBuilder.Entity<PasswordResetToken>(entity =>
        {
            entity.ToTable("password_reset_tokens");

            entity.HasIndex(e => e.ExpiresAt, "ix_password_reset_tokens_expires_at");

            entity.HasIndex(e => e.Id, "ix_password_reset_tokens_id");

            entity.HasIndex(e => e.RequestId, "ix_password_reset_tokens_request_id");

            entity.HasIndex(e => e.TokenHash, "ix_password_reset_tokens_token_hash").IsUnique();

            entity.HasIndex(e => e.UserId, "ix_password_reset_tokens_user_id");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.ExpiresAt)
                .HasColumnType("DATETIME")
                .HasColumnName("expires_at");
            entity.Property(e => e.RequestId).HasColumnName("request_id");
            entity.Property(e => e.TokenHash)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("token_hash");
            entity.Property(e => e.UsedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("used_at");
            entity.Property(e => e.UserId).HasColumnName("user_id");

            entity.HasOne(d => d.Request).WithMany(p => p.PasswordResetTokens)
                .HasForeignKey(d => d.RequestId)
                .OnDelete(DeleteBehavior.ClientSetNull);

            entity.HasOne(d => d.User).WithMany(p => p.PasswordResetTokens)
                .HasForeignKey(d => d.UserId)
                .OnDelete(DeleteBehavior.ClientSetNull);
        });

        modelBuilder.Entity<RegionalHazard>(entity =>
        {
            entity.ToTable("regional_hazards");

            entity.HasIndex(e => e.ExpiresAt, "ix_regional_hazards_expires_at");

            entity.HasIndex(e => e.HazardId, "ix_regional_hazards_hazard_id").IsUnique();

            entity.HasIndex(e => e.Id, "ix_regional_hazards_id");

            entity.HasIndex(e => e.LastSeenAt, "ix_regional_hazards_last_seen_at");

            entity.HasIndex(e => e.Status, "ix_regional_hazards_status");

            entity.HasIndex(e => new { e.Status, e.ExpiresAt }, "ix_regional_hazards_status_expires_at");

            entity.HasIndex(e => e.UpdatedAt, "ix_regional_hazards_updated_at");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.CoveragePrecision)
                .HasColumnType("VARCHAR(32)")
                .HasColumnName("coverage_precision");
            entity.Property(e => e.CoverageScope)
                .HasColumnType("VARCHAR(24)")
                .HasColumnName("coverage_scope");
            entity.Property(e => e.Description).HasColumnName("description");
            entity.Property(e => e.EffectiveAt)
                .HasColumnType("DATETIME")
                .HasColumnName("effective_at");
            entity.Property(e => e.EventEndingAt)
                .HasColumnType("DATETIME")
                .HasColumnName("event_ending_at");
            entity.Property(e => e.ExpiresAt)
                .HasColumnType("DATETIME")
                .HasColumnName("expires_at");
            entity.Property(e => e.HazardId)
                .HasColumnType("VARCHAR")
                .HasColumnName("hazard_id");
            entity.Property(e => e.HazardType)
                .HasColumnType("VARCHAR")
                .HasColumnName("hazard_type");
            entity.Property(e => e.LastSeenAt)
                .HasColumnType("DATETIME")
                .HasColumnName("last_seen_at");
            entity.Property(e => e.Location)
                .HasColumnType("VARCHAR")
                .HasColumnName("location");
            entity.Property(e => e.MessageType)
                .HasColumnType("VARCHAR(16)")
                .HasColumnName("message_type");
            entity.Property(e => e.OnsetAt)
                .HasColumnType("DATETIME")
                .HasColumnName("onset_at");
            entity.Property(e => e.ReferencesJson)
                .HasColumnType("JSON")
                .HasColumnName("references_json");
            entity.Property(e => e.SentAt)
                .HasColumnType("DATETIME")
                .HasColumnName("sent_at");
            entity.Property(e => e.Severity)
                .HasColumnType("VARCHAR")
                .HasColumnName("severity");
            entity.Property(e => e.Status)
                .HasDefaultValue("unknown")
                .HasColumnType("VARCHAR(24)")
                .HasColumnName("status");
            entity.Property(e => e.Title)
                .HasColumnType("VARCHAR")
                .HasColumnName("title");
            entity.Property(e => e.UpdatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("updated_at");
        });

        modelBuilder.Entity<RegionalOutage>(entity =>
        {
            entity.ToTable("regional_outages");

            entity.HasIndex(e => e.Id, "ix_regional_outages_id");

            entity.HasIndex(e => e.IsResolved, "ix_regional_outages_is_resolved");

            entity.HasIndex(e => e.OutageType, "ix_regional_outages_outage_type");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.AffectedArea)
                .HasColumnType("VARCHAR")
                .HasColumnName("affected_area");
            entity.Property(e => e.Description).HasColumnName("description");
            entity.Property(e => e.DetectedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("detected_at");
            entity.Property(e => e.IsResolved)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_resolved");
            entity.Property(e => e.Lat)
                .HasColumnType("FLOAT")
                .HasColumnName("lat");
            entity.Property(e => e.Lon)
                .HasColumnType("FLOAT")
                .HasColumnName("lon");
            entity.Property(e => e.OutageType)
                .HasColumnType("VARCHAR")
                .HasColumnName("outage_type");
            entity.Property(e => e.Provider)
                .HasColumnType("VARCHAR")
                .HasColumnName("provider");
            entity.Property(e => e.RadiusKm)
                .HasColumnType("FLOAT")
                .HasColumnName("radius_km");
        });

        modelBuilder.Entity<RegistrationInvite>(entity =>
        {
            entity.ToTable("registration_invites");

            entity.HasIndex(e => e.EmailNormalized, "ix_registration_invites_email_normalized");

            entity.HasIndex(e => e.ExpiresAt, "ix_registration_invites_expires_at");

            entity.HasIndex(e => e.Id, "ix_registration_invites_id");

            entity.HasIndex(e => e.TokenHash, "ix_registration_invites_token_hash").IsUnique();

            entity.HasIndex(e => e.Username, "ix_registration_invites_username");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.AccountType)
                .HasColumnType("VARCHAR(20)")
                .HasColumnName("account_type");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.CreatedBy)
                .HasColumnType("VARCHAR")
                .HasColumnName("created_by");
            entity.Property(e => e.Email)
                .HasColumnType("VARCHAR(254)")
                .HasColumnName("email");
            entity.Property(e => e.EmailNormalized)
                .HasColumnType("VARCHAR(254)")
                .HasColumnName("email_normalized");
            entity.Property(e => e.ExpiresAt)
                .HasColumnType("DATETIME")
                .HasColumnName("expires_at");
            entity.Property(e => e.RevokedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("revoked_at");
            entity.Property(e => e.Role)
                .HasColumnType("VARCHAR")
                .HasColumnName("role");
            entity.Property(e => e.TokenHash)
                .HasColumnType("VARCHAR")
                .HasColumnName("token_hash");
            entity.Property(e => e.UsedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("used_at");
            entity.Property(e => e.Username)
                .HasColumnType("VARCHAR")
                .HasColumnName("username");
        });

        modelBuilder.Entity<Role>(entity =>
        {
            entity.ToTable("roles");

            entity.HasIndex(e => e.Id, "ix_roles_id");

            entity.HasIndex(e => e.Name, "ix_roles_name").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Name)
                .HasColumnType("VARCHAR")
                .HasColumnName("name");
        });

        modelBuilder.Entity<RolePermission>(entity =>
        {
            entity.ToTable("role_permissions");

            entity.HasKey(e => new { e.RoleId, e.PermissionId });

            entity.HasIndex(e => e.PermissionId, "ix_role_permissions_permission_id");

            entity.Property(e => e.RoleId).HasColumnName("role_id");
            entity.Property(e => e.PermissionId)
                .HasMaxLength(128)
                .HasColumnType("VARCHAR(128)")
                .HasColumnName("permission_id");

            entity.HasOne<Role>().WithMany().HasForeignKey(e => e.RoleId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<RoleSiteType>(entity =>
        {
            entity.ToTable("role_site_types");

            entity.HasKey(e => new { e.RoleId, e.SiteType });

            entity.Property(e => e.RoleId).HasColumnName("role_id");
            entity.Property(e => e.SiteType)
                .HasColumnType("VARCHAR")
                .HasColumnName("site_type");

            entity.HasOne<Role>().WithMany().HasForeignKey(e => e.RoleId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<UserRole>(entity =>
        {
            entity.ToTable("user_roles");

            entity.HasKey(e => new { e.UserId, e.RoleId });

            entity.HasIndex(e => e.RoleId, "ix_user_roles_role_id");

            entity.Property(e => e.UserId).HasColumnName("user_id");
            entity.Property(e => e.RoleId).HasColumnName("role_id");

            entity.HasOne<User>().WithMany().HasForeignKey(e => e.UserId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<Role>().WithMany().HasForeignKey(e => e.RoleId).OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<SavedReport>(entity =>
        {
            entity.ToTable("saved_reports");

            entity.HasIndex(e => e.CreatedAt, "ix_saved_reports_created_at");

            entity.HasIndex(e => e.Id, "ix_saved_reports_id");

            entity.HasIndex(e => e.Title, "ix_saved_reports_title");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Author)
                .HasColumnType("VARCHAR")
                .HasColumnName("author");
            entity.Property(e => e.Content).HasColumnName("content");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.Title)
                .HasColumnType("VARCHAR")
                .HasColumnName("title");
        });

        modelBuilder.Entity<SchedulerJobConfig>(entity =>
        {
            entity.ToTable("scheduler_job_config");

            entity.HasIndex(e => e.Id, "ix_scheduler_job_config_id");

            entity.HasIndex(e => e.JobKey, "ix_scheduler_job_config_job_key").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Enabled)
                .HasColumnType("BOOLEAN")
                .HasColumnName("enabled");
            entity.Property(e => e.EveryValue).HasColumnName("every_value");
            entity.Property(e => e.JobKey)
                .HasColumnType("VARCHAR(80)")
                .HasColumnName("job_key");
            entity.Property(e => e.RunAt)
                .HasColumnType("VARCHAR(5)")
                .HasColumnName("run_at");
            entity.Property(e => e.ScheduleType)
                .HasColumnType("VARCHAR(16)")
                .HasColumnName("schedule_type");
            entity.Property(e => e.Timezone)
                .HasColumnType("VARCHAR(64)")
                .HasColumnName("timezone");
            entity.Property(e => e.Unit)
                .HasColumnType("VARCHAR(16)")
                .HasColumnName("unit");
            entity.Property(e => e.UpdatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("updated_at");
            entity.Property(e => e.UpdatedBy)
                .HasColumnType("VARCHAR(128)")
                .HasColumnName("updated_by");
            entity.Property(e => e.Weekday)
                .HasColumnType("VARCHAR(12)")
                .HasColumnName("weekday");
        });

        modelBuilder.Entity<ShiftLog>(entity =>
        {
            entity.ToTable("shift_logs");

            entity.HasIndex(e => e.Analyst, "ix_shift_logs_analyst");

            entity.HasIndex(e => e.AuthorRole, "ix_shift_logs_author_role");

            entity.HasIndex(e => new { e.IsDeleted, e.CreatedAt }, "ix_shift_logs_deleted_created");

            entity.HasIndex(e => e.Id, "ix_shift_logs_id");

            entity.HasIndex(e => e.IsDeleted, "ix_shift_logs_is_deleted");

            entity.HasIndex(e => e.ShiftDate, "ix_shift_logs_shift_date");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.Analyst)
                .HasColumnType("VARCHAR")
                .HasColumnName("analyst");
            entity.Property(e => e.AuthorRole)
                .HasColumnType("VARCHAR")
                .HasColumnName("author_role");
            entity.Property(e => e.Content).HasColumnName("content");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.IsDeleted)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_deleted");
            entity.Property(e => e.ShiftDate)
                .HasColumnType("DATETIME")
                .HasColumnName("shift_date");
            entity.Property(e => e.ShiftPeriod)
                .HasColumnType("VARCHAR")
                .HasColumnName("shift_period");
        });

        modelBuilder.Entity<SoftwareAsset>(entity =>
        {
            entity.ToTable("software_assets");

            entity.HasIndex(e => e.Id, "ix_software_assets_id");

            entity.HasIndex(e => e.Name, "ix_software_assets_name");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.LastUpdated)
                .HasColumnType("DATETIME")
                .HasColumnName("last_updated");
            entity.Property(e => e.Name)
                .HasColumnType("VARCHAR")
                .HasColumnName("name");
        });

        modelBuilder.Entity<SolarwindsAlert>(entity =>
        {
            entity.ToTable("solarwinds_alerts");

            entity.HasIndex(e => e.DeviceType, "ix_solarwinds_alerts_device_type");

            entity.HasIndex(e => e.EventType, "ix_solarwinds_alerts_event_type");

            entity.HasIndex(e => e.Id, "ix_solarwinds_alerts_id");

            entity.HasIndex(e => e.IsCorrelated, "ix_solarwinds_alerts_is_correlated");

            entity.HasIndex(e => e.IsDispatched, "ix_solarwinds_alerts_is_dispatched");

            entity.HasIndex(e => e.IsTicketed, "ix_solarwinds_alerts_is_ticketed");

            entity.HasIndex(e => e.MappedLocation, "ix_solarwinds_alerts_mapped_location");

            entity.HasIndex(e => e.NodeName, "ix_solarwinds_alerts_node_name");

            entity.HasIndex(e => e.ReceivedAt, "ix_solarwinds_alerts_received_at");

            entity.HasIndex(e => e.ResolvedAt, "ix_solarwinds_alerts_resolved_at");

            entity.HasIndex(e => e.Status, "ix_solarwinds_alerts_status");

            entity.HasIndex(e => new { e.NodeName, e.IsTicketed, e.ReceivedAt }, "ix_solarwinds_node_ticketed_received");

            entity.HasIndex(e => new { e.Status, e.ReceivedAt }, "ix_solarwinds_status_received");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.AcknowledgedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("acknowledged_at");
            entity.Property(e => e.AcknowledgedBy)
                .HasColumnType("VARCHAR")
                .HasColumnName("acknowledged_by");
            entity.Property(e => e.AiRootCause).HasColumnName("ai_root_cause");
            entity.Property(e => e.Details).HasColumnName("details");
            entity.Property(e => e.DeviceType)
                .HasColumnType("VARCHAR")
                .HasColumnName("device_type");
            entity.Property(e => e.DispatchedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("dispatched_at");
            entity.Property(e => e.DispatchedBy)
                .HasColumnType("VARCHAR")
                .HasColumnName("dispatched_by");
            entity.Property(e => e.EventCategory)
                .HasColumnType("VARCHAR")
                .HasColumnName("event_category");
            entity.Property(e => e.EventType)
                .HasColumnType("VARCHAR")
                .HasColumnName("event_type");
            entity.Property(e => e.IpAddress)
                .HasColumnType("VARCHAR")
                .HasColumnName("ip_address");
            entity.Property(e => e.IsCorrelated)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_correlated");
            entity.Property(e => e.IsDispatched)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_dispatched");
            entity.Property(e => e.IsTicketed)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_ticketed");
            entity.Property(e => e.MappedLocation)
                .HasColumnType("VARCHAR")
                .HasColumnName("mapped_location");
            entity.Property(e => e.NeedsDispatch)
                .HasColumnType("BOOLEAN")
                .HasColumnName("needs_dispatch");
            entity.Property(e => e.NodeLink)
                .HasColumnType("VARCHAR")
                .HasColumnName("node_link");
            entity.Property(e => e.NodeName)
                .HasColumnType("VARCHAR")
                .HasColumnName("node_name");
            entity.Property(e => e.OnpageSentAt)
                .HasColumnType("DATETIME")
                .HasColumnName("onpage_sent_at");
            entity.Property(e => e.RawPayload)
                .HasColumnType("JSON")
                .HasColumnName("raw_payload");
            entity.Property(e => e.ReceivedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("received_at");
            entity.Property(e => e.ResolvedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("resolved_at");
            entity.Property(e => e.Severity)
                .HasColumnType("VARCHAR")
                .HasColumnName("severity");
            entity.Property(e => e.Status)
                .HasColumnType("VARCHAR")
                .HasColumnName("status");
            entity.Property(e => e.SwTimestamp)
                .HasColumnType("VARCHAR")
                .HasColumnName("sw_timestamp");
        });

        modelBuilder.Entity<SystemConfig>(entity =>
        {
            entity.ToTable("system_config");

            entity.HasIndex(e => e.Id, "ix_system_config_id");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.AlertedEqIds).HasColumnName("alerted_eq_ids");
            entity.Property(e => e.AlertedWildfireIds).HasColumnName("alerted_wildfire_ids");
            entity.Property(e => e.BaselineOverrideCyber)
                .HasColumnType("FLOAT")
                .HasColumnName("baseline_override_cyber");
            entity.Property(e => e.BaselineOverridePhys)
                .HasColumnType("FLOAT")
                .HasColumnName("baseline_override_phys");
            entity.Property(e => e.CrimeAlertEmail).HasColumnName("crime_alert_email");
            entity.Property(e => e.CrimeAlertSms).HasColumnName("crime_alert_sms");
            entity.Property(e => e.CyberCriticalityOverride).HasColumnName("cyber_criticality_override");
            entity.Property(e => e.CyberLethalityOverride).HasColumnName("cyber_lethality_override");
            entity.Property(e => e.ElasticApiKey).HasColumnName("elastic_api_key");
            entity.Property(e => e.ElasticCaCerts).HasColumnName("elastic_ca_certs");
            entity.Property(e => e.ElasticMaxResults).HasColumnName("elastic_max_results");
            entity.Property(e => e.ElasticRequestTimeout)
                .HasColumnType("FLOAT")
                .HasColumnName("elastic_request_timeout");
            entity.Property(e => e.ElasticUrl).HasColumnName("elastic_url");
            entity.Property(e => e.SapStatusFeedUrl).HasColumnName("sap_status_feed_url");
            entity.Property(e => e.ElasticVerifyCerts)
                .HasColumnType("BOOLEAN")
                .HasColumnName("elastic_verify_certs");
            entity.Property(e => e.FailedLoginAlertEnabled)
                .HasColumnType("BOOLEAN")
                .HasColumnName("failed_login_alert_enabled");
            entity.Property(e => e.FailedLoginAlertLastSent)
                .HasColumnType("DATETIME")
                .HasColumnName("failed_login_alert_last_sent");
            entity.Property(e => e.FailedLoginAlertRecipients).HasColumnName("failed_login_alert_recipients");
            entity.Property(e => e.FailedLoginAlertThreshold).HasColumnName("failed_login_alert_threshold");
            entity.Property(e => e.FailedLoginAlertWindowMinutes).HasColumnName("failed_login_alert_window_minutes");
            entity.Property(e => e.GisCredentialJson)
                .HasColumnType("TEXT")
                .HasColumnName("gis_credential_json");
            entity.Property(e => e.GisLinksJson)
                .HasColumnType("TEXT")
                .HasColumnName("gis_links_json");
            entity.Property(e => e.FiberNetworkDatabaseConfigJson)
                .HasColumnType("TEXT")
                .HasColumnName("fiber_network_database_config_json");
            entity.Property(e => e.FiberNetworkDatabasePassword)
                .HasColumnType("TEXT")
                .HasColumnName("fiber_network_database_password");
            entity.Property(e => e.FiberNetworkDatabaseTablesJson)
                .HasColumnType("TEXT")
                .HasColumnName("fiber_network_database_tables_json");
            entity.Property(e => e.BrandingSettingsJson)
                .HasColumnType("TEXT")
                .HasColumnName("branding_settings_json");
            entity.Property(e => e.UpdatedAtUtc)
                .HasColumnType("DATETIME")
                .HasColumnName("updated_at_utc");
            entity.Property(e => e.UpdatedBy)
                .HasColumnType("VARCHAR")
                .HasColumnName("updated_by");
            // Logical reference to monitored_locations.id (no FK: adding one would rebuild system_config).
            entity.Property(e => e.ResourceHomeBaseSiteId).HasColumnName("resource_home_base_site_id");
            entity.Property(e => e.ReadinessBrief).HasColumnName("readiness_brief");
            entity.Property(e => e.ReadinessBriefTime)
                .HasColumnType("DATETIME")
                .HasColumnName("readiness_brief_time");
            entity.Property(e => e.GlobalBrief).HasColumnName("global_brief");
            entity.Property(e => e.GlobalBriefTime)
                .HasColumnType("DATETIME")
                .HasColumnName("global_brief_time");
            entity.Property(e => e.GlobalRiskOffset).HasColumnName("global_risk_offset");
            entity.Property(e => e.InternalBrief).HasColumnName("internal_brief");
            entity.Property(e => e.InternalBriefTime)
                .HasColumnType("DATETIME")
                .HasColumnName("internal_brief_time");
            entity.Property(e => e.InternalCriticalityOverride).HasColumnName("internal_criticality_override");
            entity.Property(e => e.InternalLethalityOverride).HasColumnName("internal_lethality_override");
            entity.Property(e => e.InternalRiskOffset).HasColumnName("internal_risk_offset");
            entity.Property(e => e.IsActive)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_active");
            entity.Property(e => e.ItnetworkOnpageEmail).HasColumnName("itnetwork_onpage_email");
            entity.Property(e => e.LastGlobalRisk)
                .HasColumnType("VARCHAR")
                .HasColumnName("last_global_risk");
            entity.Property(e => e.LastInternalRisk)
                .HasColumnType("VARCHAR")
                .HasColumnName("last_internal_risk");
            entity.Property(e => e.LastRiskAlertTime)
                .HasColumnType("DATETIME")
                .HasColumnName("last_risk_alert_time");
            entity.Property(e => e.LlmApiKey)
                .HasColumnType("VARCHAR")
                .HasColumnName("llm_api_key");
            entity.Property(e => e.LlmContextWindow).HasColumnName("llm_context_window");
            entity.Property(e => e.LlmEnableThinking)
                .HasColumnType("BOOLEAN")
                .HasColumnName("llm_enable_thinking");
            entity.Property(e => e.LlmGlobalBriefEnableThinking)
                .HasColumnType("BOOLEAN")
                .HasColumnName("llm_global_brief_enable_thinking");
            entity.Property(e => e.LlmInfrastructureStabilityBriefEnableThinking)
                .HasColumnType("BOOLEAN")
                .HasColumnName("llm_infrastructure_stability_brief_enable_thinking");
            entity.Property(e => e.LlmInternalBriefEnableThinking)
                .HasColumnType("BOOLEAN")
                .HasColumnName("llm_internal_brief_enable_thinking");
            entity.Property(e => e.LlmRegionalWeatherBriefEnableThinking)
                .HasColumnType("BOOLEAN")
                .HasColumnName("llm_regional_weather_brief_enable_thinking");
            entity.Property(e => e.LlmResourceBriefEnableThinking)
                .HasColumnType("BOOLEAN")
                .HasColumnName("llm_resource_brief_enable_thinking");
            entity.Property(e => e.LlmUnifiedBriefEnableThinking)
                .HasColumnType("BOOLEAN")
                .HasColumnName("llm_unified_brief_enable_thinking");
            entity.Property(e => e.LlmEndpoint)
                .HasColumnType("VARCHAR")
                .HasColumnName("llm_endpoint");
            entity.Property(e => e.LlmModelName)
                .HasColumnType("VARCHAR")
                .HasColumnName("llm_model_name");
            entity.Property(e => e.LlmProvider)
                .HasDefaultValue("openai_compatible")
                .HasColumnType("VARCHAR(32)")
                .HasColumnName("llm_provider");
            entity.Property(e => e.MonitoredAsns)
                .HasColumnType("VARCHAR")
                .HasColumnName("monitored_asns");
            entity.Property(e => e.NetCountermeasures).HasColumnName("net_countermeasures");
            entity.Property(e => e.NocNotifyEmail).HasColumnName("noc_notify_email");
            entity.Property(e => e.NocOnpageEmail).HasColumnName("noc_onpage_email");
            entity.Property(e => e.PermissionCatalogVersion).HasColumnName("permission_catalog_version");
            entity.Property(e => e.PhysicalCriticalityOverride).HasColumnName("physical_criticality_override");
            entity.Property(e => e.PhysicalLethalityOverride).HasColumnName("physical_lethality_override");
            entity.Property(e => e.PublicAppUrl)
                .HasColumnType("VARCHAR")
                .HasColumnName("public_app_url");
            entity.Property(e => e.RemedyforceTicketEmail).HasColumnName("remedyforce_ticket_email");
            entity.Property(e => e.RiskAlertRecipients).HasColumnName("risk_alert_recipients");
            entity.Property(e => e.RollingSummary).HasColumnName("rolling_summary");
            entity.Property(e => e.RollingSummaryTime)
                .HasColumnType("DATETIME")
                .HasColumnName("rolling_summary_time");
            entity.Property(e => e.SchedulerAppliedRevision).HasColumnName("scheduler_applied_revision");
            entity.Property(e => e.SchedulerRevision).HasColumnName("scheduler_revision");
            entity.Property(e => e.ScoringMode)
                .HasColumnType("VARCHAR")
                .HasColumnName("scoring_mode");
            entity.Property(e => e.SmtpEnabled)
                .HasColumnType("BOOLEAN")
                .HasColumnName("smtp_enabled");
            entity.Property(e => e.SmtpPassword)
                .HasColumnType("VARCHAR")
                .HasColumnName("smtp_password");
            entity.Property(e => e.SmtpPort).HasColumnName("smtp_port");
            entity.Property(e => e.SmtpRecipient)
                .HasColumnType("VARCHAR")
                .HasColumnName("smtp_recipient");
            entity.Property(e => e.SmtpSender)
                .HasColumnType("VARCHAR")
                .HasColumnName("smtp_sender");
            entity.Property(e => e.SmtpServer)
                .HasColumnType("VARCHAR")
                .HasColumnName("smtp_server");
            entity.Property(e => e.SmtpUsername)
                .HasColumnType("VARCHAR")
                .HasColumnName("smtp_username");
            entity.Property(e => e.SysCountermeasures).HasColumnName("sys_countermeasures");
            entity.Property(e => e.TechStack).HasColumnName("tech_stack");
            entity.Property(e => e.UnifiedBrief).HasColumnName("unified_brief");
            entity.Property(e => e.UnifiedBriefTime)
                .HasColumnType("DATETIME")
                .HasColumnName("unified_brief_time");
            entity.Property(e => e.WildfireProximityState).HasColumnName("wildfire_proximity_state");
        });

        modelBuilder.Entity<TimelineEvent>(entity =>
        {
            entity.ToTable("timeline_events");

            entity.HasIndex(e => e.EventType, "ix_timeline_events_event_type");

            entity.HasIndex(e => e.Id, "ix_timeline_events_id");

            entity.HasIndex(e => e.SiteName, "ix_timeline_events_site_name");

            entity.HasIndex(e => e.Source, "ix_timeline_events_source");

            entity.HasIndex(e => e.Timestamp, "ix_timeline_events_timestamp");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.EventType)
                .HasColumnType("VARCHAR")
                .HasColumnName("event_type");
            entity.Property(e => e.Message)
                .HasColumnType("VARCHAR")
                .HasColumnName("message");
            entity.Property(e => e.SiteName)
                .HasColumnType("VARCHAR(255)")
                .HasColumnName("site_name");
            entity.Property(e => e.Source)
                .HasColumnType("VARCHAR")
                .HasColumnName("source");
            entity.Property(e => e.Timestamp)
                .HasColumnType("DATETIME")
                .HasColumnName("timestamp");
        });

        modelBuilder.Entity<User>(entity =>
        {
            entity.ToTable("users");

            entity.HasIndex(e => e.AccountType, "ix_users_account_type");

            entity.HasIndex(e => e.Id, "ix_users_id");

            entity.HasIndex(e => e.IsActive, "ix_users_is_active");

            entity.HasIndex(e => e.LastActivityAt, "ix_users_last_activity_at");

            entity.HasIndex(e => e.LastLoginAt, "ix_users_last_login_at");

            entity.HasIndex(e => e.SessionToken, "ix_users_session_token");

            entity.HasIndex(e => e.Username, "ix_users_username").IsUnique();

            entity.HasIndex(e => e.EmailNormalized, "uq_users_email_normalized").IsUnique();

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.AccountType)
                .HasColumnType("VARCHAR(20)")
                .HasColumnName("account_type");
            entity.Property(e => e.ContactInfo)
                .HasColumnType("VARCHAR")
                .HasColumnName("contact_info");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.DefaultShift)
                .HasColumnType("VARCHAR")
                .HasColumnName("default_shift");
            entity.Property(e => e.Email)
                .HasColumnType("VARCHAR(254)")
                .HasColumnName("email");
            entity.Property(e => e.EmailNormalized)
                .HasColumnType("VARCHAR(254)")
                .HasColumnName("email_normalized");
            entity.Property(e => e.EmailVerifiedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("email_verified_at");
            entity.Property(e => e.FullName)
                .HasColumnType("VARCHAR")
                .HasColumnName("full_name");
            entity.Property(e => e.IsActive)
                .HasColumnType("BOOLEAN")
                .HasColumnName("is_active");
            entity.Property(e => e.JobTitle)
                .HasColumnType("VARCHAR")
                .HasColumnName("job_title");
            entity.Property(e => e.LastActivityAt)
                .HasColumnType("DATETIME")
                .HasColumnName("last_activity_at");
            entity.Property(e => e.LastLoginAt)
                .HasColumnType("DATETIME")
                .HasColumnName("last_login_at");
            entity.Property(e => e.PasswordHash)
                .HasColumnType("VARCHAR")
                .HasColumnName("password_hash");
            entity.Property(e => e.SessionToken)
                .HasColumnType("VARCHAR")
                .HasColumnName("session_token");
            entity.Property(e => e.Theme)
                .HasColumnType("VARCHAR")
                .HasColumnName("theme");
            entity.Property(e => e.Clock24h)
                .HasColumnType("BOOLEAN")
                .HasColumnName("clock_24h");
            entity.Property(e => e.Favorites)
                .HasColumnType("TEXT")
                .HasColumnName("favorites");
            entity.Property(e => e.Username)
                .HasColumnType("VARCHAR")
                .HasColumnName("username");
        });

        modelBuilder.Entity<UserSession>(entity =>
        {
            entity.ToTable("user_sessions");

            entity.HasIndex(e => e.Id, "ix_user_sessions_id");

            entity.HasIndex(e => e.Token, "ix_user_sessions_token").IsUnique();

            entity.HasIndex(e => e.UserId, "ix_user_sessions_user_id");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.CreatedAt)
                .HasColumnType("DATETIME")
                .HasColumnName("created_at");
            entity.Property(e => e.Token)
                .HasColumnType("VARCHAR")
                .HasColumnName("token");
            entity.Property(e => e.UserId).HasColumnName("user_id");

            entity.HasOne(d => d.User).WithMany(p => p.UserSessions)
                .HasForeignKey(d => d.UserId)
                .OnDelete(DeleteBehavior.ClientSetNull);
        });

        modelBuilder.Entity<UserWeatherPref>(entity =>
        {
            entity.ToTable("user_weather_prefs");

            entity.HasIndex(e => e.Id, "ix_user_weather_prefs_id");

            entity.HasIndex(e => e.Username, "ix_user_weather_prefs_username");

            entity.Property(e => e.Id)
                .ValueGeneratedNever()
                .HasColumnName("id");
            entity.Property(e => e.AlertType)
                .HasColumnType("VARCHAR")
                .HasColumnName("alert_type");
            entity.Property(e => e.Username)
                .HasColumnType("VARCHAR")
                .HasColumnName("username");
        });

        modelBuilder.Entity<FiberIncident>(entity =>
        {
            entity.ToTable("fiber_incidents");
            entity.HasIndex(e => e.Status, "ix_fiber_incidents_status");
            entity.HasIndex(e => e.StartedAtUtc, "ix_fiber_incidents_started_at_utc");
            entity.HasIndex(e => e.ClosedAtUtc, "ix_fiber_incidents_closed_at_utc");
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Status).HasColumnType("VARCHAR(16)").HasColumnName("status");
            entity.Property(e => e.StartedAtUtc).HasColumnType("DATETIME").HasColumnName("started_at_utc");
            entity.Property(e => e.ALocation).HasColumnType("VARCHAR(255)").HasColumnName("a_location");
            entity.Property(e => e.ZLocation).HasColumnType("VARCHAR(255)").HasColumnName("z_location");
            entity.Property(e => e.StartSpliceId).HasColumnType("VARCHAR(128)").HasColumnName("start_splice_id");
            entity.Property(e => e.EndSpliceId).HasColumnType("VARCHAR(128)").HasColumnName("end_splice_id");
            entity.Property(e => e.OnSiteContactName).HasColumnType("VARCHAR(128)").HasColumnName("on_site_contact_name");
            entity.Property(e => e.OnSiteContactPhone).HasColumnType("VARCHAR(64)").HasColumnName("on_site_contact_phone");
            entity.Property(e => e.OnSiteContactEmail).HasColumnType("VARCHAR(254)").HasColumnName("on_site_contact_email");
            entity.Property(e => e.RouteState).HasColumnType("VARCHAR(16)").HasColumnName("route_state");
            entity.Property(e => e.RouteRetrievedAtUtc).HasColumnType("DATETIME").HasColumnName("route_retrieved_at_utc");
            entity.Property(e => e.RouteSourceRevision).HasColumnType("VARCHAR").HasColumnName("route_source_revision");
            entity.Property(e => e.ClosureReason).HasColumnType("VARCHAR(2000)").HasColumnName("closure_reason");
            entity.Property(e => e.ClosureBrief).HasColumnType("VARCHAR(20000)").HasColumnName("closure_brief");
            entity.Property(e => e.ClosureBriefGeneratedAtUtc).HasColumnType("DATETIME").HasColumnName("closure_brief_generated_at_utc");
            entity.Property(e => e.AiBrief).HasColumnType("TEXT").HasColumnName("ai_brief");
            entity.Property(e => e.AiBriefGeneratedAtUtc).HasColumnType("DATETIME").HasColumnName("ai_brief_generated_at_utc");
            entity.Property(e => e.CreatedAtUtc).HasColumnType("DATETIME").HasColumnName("created_at_utc");
            entity.Property(e => e.CreatedBy).HasColumnName("created_by");
            entity.Property(e => e.UpdatedAtUtc).HasColumnType("DATETIME").HasColumnName("updated_at_utc");
            entity.Property(e => e.ClosedAtUtc).HasColumnType("DATETIME").HasColumnName("closed_at_utc");
            entity.Property(e => e.ClosedBy).HasColumnName("closed_by");
        });

        modelBuilder.Entity<IncidentCircuitSnapshot>(entity =>
        {
            entity.ToTable("fiber_incident_circuits");
            entity.HasIndex(e => new { e.IncidentId, e.DisplayOrder }, "ix_fiber_incident_circuits_order");
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.IncidentId).HasColumnName("incident_id");
            entity.Property(e => e.SourceDirectoryId).HasColumnName("source_directory_id");
            entity.Property(e => e.CircuitNetworkOrderId).HasColumnType("VARCHAR(200)").HasColumnName("circuit_network_order_id");
            entity.Property(e => e.Company).HasColumnType("VARCHAR(200)").HasColumnName("company");
            entity.Property(e => e.ALocation).HasColumnType("VARCHAR(250)").HasColumnName("a_location");
            entity.Property(e => e.ZLocation).HasColumnType("VARCHAR(250)").HasColumnName("z_location");
            entity.Property(e => e.DisplayOrder).HasColumnName("display_order");
            entity.HasOne<FiberIncident>().WithMany().HasForeignKey(e => e.IncidentId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<IncidentSection>(entity =>
        {
            entity.ToTable("fiber_incident_sections");
            entity.HasIndex(e => new { e.IncidentId, e.GisSpanId }, "ux_fiber_incident_sections_incident_span").IsUnique();
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.IncidentId).HasColumnName("incident_id");
            entity.Property(e => e.GisSpanId).HasColumnType("VARCHAR").HasColumnName("gis_span_id");
            entity.Property(e => e.Name).HasColumnType("VARCHAR(255)").HasColumnName("name");
            entity.Property(e => e.FromNodeId).HasColumnType("VARCHAR(128)").HasColumnName("from_node_id");
            entity.Property(e => e.ToNodeId).HasColumnType("VARCHAR(128)").HasColumnName("to_node_id");
            entity.Property(e => e.GeometryGeoJson).HasColumnType("TEXT").HasColumnName("geometry_geojson");
            entity.Property(e => e.MeasuredLengthM).HasColumnType("FLOAT").HasColumnName("measured_length_m");
            entity.Property(e => e.RestorationState).HasColumnType("VARCHAR(16)").HasColumnName("restoration_state");
            entity.Property(e => e.RestoredAtUtc).HasColumnType("DATETIME").HasColumnName("restored_at_utc");
            entity.Property(e => e.RestoredBy).HasColumnName("restored_by");
            entity.Property(e => e.SourceRevision).HasColumnType("VARCHAR").HasColumnName("source_revision");
            entity.Property(e => e.SpanNumber).HasColumnType("VARCHAR(128)").HasColumnName("span_number");
            entity.Property(e => e.Section).HasColumnType("VARCHAR(128)").HasColumnName("section");
            entity.HasOne<FiberIncident>().WithMany().HasForeignKey(e => e.IncidentId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<IncidentRouteSnapshot>(entity =>
        {
            entity.ToTable("fiber_incident_routes");
            entity.HasIndex(e => new { e.IncidentId, e.Kind }, "ix_fiber_incident_routes_incident_kind");
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.IncidentId).HasColumnName("incident_id");
            entity.Property(e => e.Kind).HasColumnType("VARCHAR(16)").HasColumnName("kind");
            entity.Property(e => e.StartSpliceId).HasColumnType("VARCHAR(128)").HasColumnName("start_splice_id");
            entity.Property(e => e.EndSpliceId).HasColumnType("VARCHAR(128)").HasColumnName("end_splice_id");
            entity.Property(e => e.RouteState).HasColumnType("VARCHAR(16)").HasColumnName("route_state");
            entity.Property(e => e.RetrievedAtUtc).HasColumnType("DATETIME").HasColumnName("retrieved_at_utc");
            entity.Property(e => e.SourceRevision).HasColumnType("VARCHAR").HasColumnName("source_revision");
            entity.Property(e => e.SourceLinkId).HasColumnType("VARCHAR").HasColumnName("source_link_id");
            entity.Property(e => e.SourceLinkNameSnapshot).HasColumnType("VARCHAR(255)").HasColumnName("source_link_name_snapshot");
            entity.Property(e => e.TotalMeasuredLengthM).HasColumnType("FLOAT").HasColumnName("total_measured_length_m");
            entity.HasOne<FiberIncident>().WithMany().HasForeignKey(e => e.IncidentId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<IncidentRouteSpan>(entity =>
        {
            entity.ToTable("fiber_incident_route_spans");
            entity.HasKey(e => new { e.RouteSnapshotId, e.IncidentSectionId });
            entity.HasIndex(e => new { e.RouteSnapshotId, e.Sequence }, "ux_fiber_incident_route_spans_sequence").IsUnique();
            entity.Property(e => e.RouteSnapshotId).HasColumnName("route_snapshot_id");
            entity.Property(e => e.IncidentSectionId).HasColumnName("incident_section_id");
            entity.Property(e => e.Sequence).HasColumnName("sequence");
            entity.HasOne<IncidentRouteSnapshot>().WithMany().HasForeignKey(e => e.RouteSnapshotId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<IncidentSection>().WithMany().HasForeignKey(e => e.IncidentSectionId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<IncidentRoutePoint>(entity =>
        {
            entity.ToTable("fiber_incident_route_points");
            entity.HasIndex(e => new { e.RouteSnapshotId, e.Sequence }, "ix_fiber_incident_route_points_order");
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.RouteSnapshotId).HasColumnName("route_snapshot_id");
            entity.Property(e => e.IncidentId).HasColumnName("incident_id");
            entity.Property(e => e.GisFeatureId).HasColumnType("VARCHAR(128)").HasColumnName("gis_feature_id");
            entity.Property(e => e.Kind).HasColumnType("VARCHAR(16)").HasColumnName("kind");
            entity.Property(e => e.Name).HasColumnType("VARCHAR(255)").HasColumnName("name");
            entity.Property(e => e.OnSpanId).HasColumnType("VARCHAR(128)").HasColumnName("on_span_id");
            entity.Property(e => e.Sequence).HasColumnName("sequence");
            entity.Property(e => e.GeometryGeoJson).HasColumnType("TEXT").HasColumnName("geometry_geojson");
            entity.Property(e => e.SourceRevision).HasColumnType("VARCHAR").HasColumnName("source_revision");
            entity.HasOne<IncidentRouteSnapshot>().WithMany().HasForeignKey(e => e.RouteSnapshotId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<FiberIncident>().WithMany().HasForeignKey(e => e.IncidentId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<IncidentCrewIdentity>(entity =>
        {
            entity.ToTable("fiber_incident_crew_identities");
            entity.HasIndex(e => e.CrewType, "ix_fiber_incident_crew_identities_type");
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.CrewType).HasColumnType("VARCHAR(16)").HasColumnName("crew_type");
            entity.Property(e => e.CompanyName).HasColumnType("VARCHAR(128)").HasColumnName("company_name");
            entity.Property(e => e.CrewName).HasColumnType("VARCHAR(128)").HasColumnName("crew_name");
            entity.Property(e => e.LeadName).HasColumnType("VARCHAR(128)").HasColumnName("lead_name");
            entity.Property(e => e.Email).HasColumnType("VARCHAR(254)").HasColumnName("email");
            entity.Property(e => e.Phone).HasColumnType("VARCHAR(64)").HasColumnName("phone");
            entity.Property(e => e.CreatedAtUtc).HasColumnType("DATETIME").HasColumnName("created_at_utc");
            entity.Property(e => e.CreatedBy).HasColumnName("created_by");
            entity.Property(e => e.UpdatedAtUtc).HasColumnType("DATETIME").HasColumnName("updated_at_utc");
        });

        modelBuilder.Entity<IncidentCrewAssignment>(entity =>
        {
            entity.ToTable("fiber_incident_crews");
            entity.HasIndex(e => e.IncidentId, "ix_fiber_incident_crews_incident_id");
            entity.HasIndex(e => e.CrewIdentityId, "ix_fiber_incident_crews_crew_identity_id");
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.IncidentId).HasColumnName("incident_id");
            entity.Property(e => e.CrewIdentityId).HasColumnName("crew_identity_id");
            entity.Property(e => e.CrewType).HasColumnType("VARCHAR(16)").HasColumnName("crew_type");
            entity.Property(e => e.CompanyName).HasColumnType("VARCHAR(128)").HasColumnName("company_name");
            entity.Property(e => e.CrewName).HasColumnType("VARCHAR(128)").HasColumnName("crew_name");
            entity.Property(e => e.LeadName).HasColumnType("VARCHAR(128)").HasColumnName("lead_name");
            entity.Property(e => e.Email).HasColumnType("VARCHAR(254)").HasColumnName("email");
            entity.Property(e => e.Phone).HasColumnType("VARCHAR(64)").HasColumnName("phone");
            entity.Property(e => e.DispatchedAtUtc).HasColumnType("DATETIME").HasColumnName("dispatched_at_utc");
            entity.Property(e => e.OnSiteAtUtc).HasColumnType("DATETIME").HasColumnName("on_site_at_utc");
            entity.Property(e => e.WorkStartedAtUtc).HasColumnType("DATETIME").HasColumnName("work_started_at_utc");
            entity.Property(e => e.WorkCompletedAtUtc).HasColumnType("DATETIME").HasColumnName("work_completed_at_utc");
            entity.Property(e => e.CreatedAtUtc).HasColumnType("DATETIME").HasColumnName("created_at_utc");
            entity.Property(e => e.CreatedBy).HasColumnName("created_by");
            entity.HasOne<FiberIncident>().WithMany().HasForeignKey(e => e.IncidentId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<IncidentCrewIdentity>().WithMany().HasForeignKey(e => e.CrewIdentityId).OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<FiberIncidentCompany>(entity =>
        {
            entity.ToTable("fiber_incident_companies");
            entity.HasIndex(e => e.Name, "ux_fiber_incident_companies_name").IsUnique();
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.Name).UseCollation("NOCASE").HasColumnType("VARCHAR(128)").HasColumnName("name");
            entity.Property(e => e.CreatedAtUtc).HasColumnType("DATETIME").HasColumnName("created_at_utc");
            entity.Property(e => e.CreatedBy).HasColumnName("created_by");
            entity.Property(e => e.UpdatedAtUtc).HasColumnType("DATETIME").HasColumnName("updated_at_utc");
            entity.Property(e => e.UpdatedBy).HasColumnName("updated_by");
        });

        modelBuilder.Entity<FiberIncidentCrewType>(entity =>
        {
            entity.ToTable("fiber_incident_crew_types");
            entity.HasIndex(e => new { e.CompanyId, e.Name }, "ux_fiber_incident_crew_types_company_name").IsUnique();
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.CompanyId).HasColumnName("company_id");
            entity.Property(e => e.Name).UseCollation("NOCASE").HasColumnType("VARCHAR(128)").HasColumnName("name");
            entity.Property(e => e.CreatedAtUtc).HasColumnType("DATETIME").HasColumnName("created_at_utc");
            entity.Property(e => e.CreatedBy).HasColumnName("created_by");
            entity.Property(e => e.UpdatedAtUtc).HasColumnType("DATETIME").HasColumnName("updated_at_utc");
            entity.Property(e => e.UpdatedBy).HasColumnName("updated_by");
            entity.HasOne<FiberIncidentCompany>().WithMany().HasForeignKey(e => e.CompanyId).OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<FiberIncidentCrewGroup>(entity =>
        {
            entity.ToTable("fiber_incident_crew_groups");
            entity.HasIndex(e => new { e.IncidentId, e.CrewTypeId }, "ux_fiber_incident_crew_groups_incident_type").IsUnique();
            entity.HasIndex(e => e.CrewTypeId, "ix_fiber_incident_crew_groups_crew_type_id");
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.IncidentId).HasColumnName("incident_id");
            entity.Property(e => e.CrewTypeId).HasColumnName("crew_type_id");
            entity.Property(e => e.CompanyNameSnapshot).HasColumnType("VARCHAR(128)").HasColumnName("company_name_snapshot");
            entity.Property(e => e.CrewTypeNameSnapshot).HasColumnType("VARCHAR(128)").HasColumnName("crew_type_name_snapshot");
            entity.Property(e => e.CrewCount).HasColumnName("crew_count");
            entity.Property(e => e.LeadNamesJson).HasColumnType("TEXT").HasColumnName("lead_names_json");
            entity.Property(e => e.LeadName).HasColumnType("VARCHAR(128)").HasColumnName("lead_name");
            entity.Property(e => e.Phone).HasColumnType("VARCHAR(64)").HasColumnName("phone");
            entity.Property(e => e.Email).HasColumnType("VARCHAR(254)").HasColumnName("email");
            entity.Property(e => e.DispatchedAtUtc).HasColumnType("DATETIME").HasColumnName("dispatched_at_utc");
            entity.Property(e => e.OnSiteAtUtc).HasColumnType("DATETIME").HasColumnName("on_site_at_utc");
            entity.Property(e => e.WorkStartedAtUtc).HasColumnType("DATETIME").HasColumnName("work_started_at_utc");
            entity.Property(e => e.WorkCompletedAtUtc).HasColumnType("DATETIME").HasColumnName("work_completed_at_utc");
            entity.Property(e => e.ReleasedAtUtc).HasColumnType("DATETIME").HasColumnName("released_at_utc");
            entity.Property(e => e.CreatedAtUtc).HasColumnType("DATETIME").HasColumnName("created_at_utc");
            entity.Property(e => e.CreatedBy).HasColumnName("created_by");
            entity.Property(e => e.UpdatedAtUtc).HasColumnType("DATETIME").HasColumnName("updated_at_utc");
            entity.Property(e => e.UpdatedBy).HasColumnName("updated_by");
            entity.HasOne<FiberIncident>().WithMany().HasForeignKey(e => e.IncidentId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<FiberIncidentCrewType>().WithMany().HasForeignKey(e => e.CrewTypeId).OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<IncidentTimelineEntry>(entity =>
        {
            entity.ToTable("fiber_incident_timeline");
            entity.HasIndex(e => new { e.IncidentId, e.EventAtUtc }, "ix_fiber_incident_timeline_incident_event");
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.IncidentId).HasColumnName("incident_id");
            entity.Property(e => e.EventType).HasColumnType("VARCHAR(32)").HasColumnName("event_type");
            entity.Property(e => e.Body).HasColumnType("TEXT").HasColumnName("body");
            entity.Property(e => e.EventAtUtc).HasColumnType("DATETIME").HasColumnName("event_at_utc");
            entity.Property(e => e.RecordedAtUtc).HasColumnType("DATETIME").HasColumnName("recorded_at_utc");
            entity.Property(e => e.ActorUserId).HasColumnName("actor_user_id");
            entity.Property(e => e.ActorDisplayName).HasColumnType("VARCHAR(128)").HasColumnName("actor_display_name");
            entity.Property(e => e.CrewAssignmentId).HasColumnName("crew_assignment_id");
            entity.Property(e => e.SectionId).HasColumnName("section_id");
            entity.Property(e => e.CommunicationId).HasColumnName("communication_id");
            entity.Property(e => e.RouteSnapshotId).HasColumnName("route_snapshot_id");
            entity.Property(e => e.RangeStartSpliceId).HasColumnType("VARCHAR(128)").HasColumnName("range_start_splice_id");
            entity.Property(e => e.RangeEndSpliceId).HasColumnType("VARCHAR(128)").HasColumnName("range_end_splice_id");
            entity.HasOne<FiberIncident>().WithMany().HasForeignKey(e => e.IncidentId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<IncidentCommunication>(entity =>
        {
            entity.ToTable("fiber_incident_communications");
            entity.HasIndex(e => new { e.IncidentId, e.CreatedAtUtc }, "ix_fiber_incident_communications_incident_created");
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.IncidentId).HasColumnName("incident_id");
            entity.Property(e => e.CreatedBy).HasColumnName("created_by");
            entity.Property(e => e.CreatedAtUtc).HasColumnType("DATETIME").HasColumnName("created_at_utc");
            entity.Property(e => e.UpdatedAtUtc).HasColumnType("DATETIME").HasColumnName("updated_at_utc");
            entity.Property(e => e.Subject).HasColumnType("VARCHAR(250)").HasColumnName("subject");
            entity.Property(e => e.Body).HasColumnType("TEXT").HasColumnName("body");
            entity.Property(e => e.RecipientSnapshotJson).HasColumnType("TEXT").HasColumnName("recipient_snapshot_json");
            entity.Property(e => e.State).HasColumnType("VARCHAR(16)").HasColumnName("state");
            entity.HasOne<FiberIncident>().WithMany().HasForeignKey(e => e.IncidentId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<IncidentCommunicationDelivery>(entity =>
        {
            entity.ToTable("fiber_incident_communication_deliveries");
            entity.HasIndex(e => e.CommunicationId, "ix_fiber_incident_communication_deliveries_communication");
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.CommunicationId).HasColumnName("communication_id");
            entity.Property(e => e.Company).HasColumnType("VARCHAR(200)").HasColumnName("company");
            entity.Property(e => e.RecipientSnapshotJson).HasColumnType("TEXT").HasColumnName("recipient_snapshot_json");
            entity.Property(e => e.OperationalEmailId).HasColumnName("operational_email_id");
            entity.Property(e => e.DeliveryId).HasColumnName("delivery_id");
            entity.Property(e => e.Status).HasColumnType("VARCHAR(16)").HasColumnName("status");
            entity.Property(e => e.SentAtUtc).HasColumnType("DATETIME").HasColumnName("sent_at_utc");
            entity.Property(e => e.FailureDetail).HasColumnType("VARCHAR(1000)").HasColumnName("failure_detail");
            entity.HasOne<IncidentCommunication>().WithMany().HasForeignKey(e => e.CommunicationId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<IncidentArtifact>(entity =>
        {
            entity.ToTable("fiber_incident_artifacts");
            entity.HasIndex(e => new { e.IncidentId, e.Type }, "ux_fiber_incident_artifacts_incident_type").IsUnique();
            entity.Property(e => e.Id).HasColumnName("id");
            entity.Property(e => e.IncidentId).HasColumnName("incident_id");
            entity.Property(e => e.Type).HasColumnType("VARCHAR(16)").HasColumnName("type");
            entity.Property(e => e.Status).HasColumnType("VARCHAR(16)").HasColumnName("status");
            entity.Property(e => e.MediaType).HasColumnType("VARCHAR(128)").HasColumnName("media_type");
            entity.Property(e => e.FileName).HasColumnType("VARCHAR(255)").HasColumnName("filename");
            entity.Property(e => e.ContentBytes).HasColumnType("BLOB").HasColumnName("content_bytes");
            entity.Property(e => e.ByteCount).HasColumnName("byte_count");
            entity.Property(e => e.Sha256).HasColumnType("VARCHAR(64)").HasColumnName("sha256");
            entity.Property(e => e.GeneratedAtUtc).HasColumnType("DATETIME").HasColumnName("generated_at_utc");
            entity.Property(e => e.SourceRevision).HasColumnType("VARCHAR").HasColumnName("source_revision");
            entity.HasOne<FiberIncident>().WithMany().HasForeignKey(e => e.IncidentId).OnDelete(DeleteBehavior.Cascade);
        });

        OnModelCreatingPartial(modelBuilder);
    }

    partial void OnModelCreatingPartial(ModelBuilder modelBuilder);
}
