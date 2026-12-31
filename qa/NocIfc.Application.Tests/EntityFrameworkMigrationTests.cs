using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Application.Features.Settings;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.EntityFramework.Entities;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class EntityFrameworkMigrationTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("noc-ifc-migrate-").FullName;

    public void Dispose() => Directory.Delete(_directory, true);

    [Fact]
    public void BaselineMigrationMatchesAlembicBaselineSchema()
    {
        var path = NewPath();
        TestDatabases.CreateBaseline(path);
        var expected = SchemaSnapshot.AlembicBaseline();
        var actual = SchemaSnapshot.Read(path);
        Assert.True(expected.SequenceEqual(actual), SchemaSnapshot.Diff(expected, actual));
    }

    // Every change after the baseline is listed here, so a migration cannot alter the schema
    // (for example through an EF table rebuild) beyond what it intends.
    [Fact]
    public void FreshDatabaseIsBaselineWithOnlyIntendedLaterChanges()
    {
        var path = NewPath();
        Assert.Equal([DatabaseMigrator.LatestMigrationId], DatabaseMigrator.Migrate(path).TakeLast(1));
        var actual = SchemaSnapshot.Read(path);
        Assert.True(LatestSchema().SequenceEqual(actual), SchemaSnapshot.Diff(LatestSchema(), actual));
    }

    [Fact]
    public void RetiredThreatHuntingAndElasticStateIsRemovedWithoutAffectingArticlesOrKev()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261229201511_AddInfrastructureStabilityDevices");
        }

        Execute(path, """
            INSERT INTO articles (id, title, link, score_status)
            VALUES (1, 'Retained article', 'https://example.invalid/article', 'legacy');
            INSERT INTO cve_items (id, cve_id, vendor, product, vulnerability_name, date_added, description, required_action, due_date)
            VALUES (1, 'CVE-2026-1234', 'Vendor', 'Product', 'Vulnerability', '2026-12-01',
                    'Description', 'Apply the fix', '2026-12-30');
            INSERT INTO elastic_events (id, severity) VALUES ('event-1', 'High');
            INSERT INTO extracted_iocs (article_id, indicator_type, indicator_value)
            VALUES (1, 'Domain', 'example.invalid');
            INSERT INTO roles (id, name) VALUES (1, 'analyst');
            INSERT INTO role_permissions (role_id, permission_id) VALUES
                (1, 'page.threat-hunting'),
                (1, 'tab.threat-hunting.ioc'),
                (1, 'tab.threat-hunting.hunt'),
                (1, 'tab.threat-hunting.siem'),
                (1, 'page.threat-telemetry');
            INSERT INTO scheduler_job_config
                (id, job_key, schedule_type, every_value, unit, timezone, enabled, updated_at)
            VALUES
                (1, 'elastic_sync', 'interval', 6, 'minutes', 'America/Chicago', 1, '2026-12-30 00:00:00'),
                (2, 'rss_fetch', 'interval', 5, 'minutes', 'America/Chicago', 1, '2026-12-30 00:00:00');
            """);

        DatabaseMigrator.Migrate(path);

        Assert.Equal(0L, Scalar(path, """
            SELECT count(*) FROM sqlite_master
            WHERE type = 'table' AND name IN ('elastic_events', 'extracted_iocs')
            """));
        Assert.Equal(0L, Scalar(path, """
            SELECT count(*) FROM pragma_table_info('system_config')
            WHERE name IN (
                'elastic_api_key', 'elastic_ca_certs', 'elastic_max_results',
                'elastic_request_timeout', 'elastic_url', 'elastic_verify_certs')
            """));
        Assert.Equal(0L, Scalar(path, """
            SELECT count(*) FROM role_permissions
            WHERE permission_id IN (
                'page.threat-hunting', 'tab.threat-hunting.ioc',
                'tab.threat-hunting.hunt', 'tab.threat-hunting.siem')
            """));
        Assert.Equal(0L, Scalar(path, "SELECT count(*) FROM scheduler_job_config WHERE job_key = 'elastic_sync'"));
        Assert.Equal(1L, Scalar(path, "SELECT count(*) FROM role_permissions WHERE permission_id = 'page.threat-telemetry'"));
        Assert.Equal(1L, Scalar(path, "SELECT count(*) FROM scheduler_job_config WHERE job_key = 'rss_fetch'"));
        Assert.Equal("Retained article", Scalar(path, "SELECT title FROM articles WHERE id = 1"));
        Assert.Equal("CVE-2026-1234", Scalar(path, "SELECT cve_id FROM cve_items WHERE id = 1"));

        using (var context = NocIfcDbContext.Create(path))
        {
            var migrator = context.GetService<IMigrator>();
            Assert.Throws<NotSupportedException>(() =>
                migrator.Migrate("20261229201511_AddInfrastructureStabilityDevices"));
        }
        Assert.Equal("Retained article", Scalar(path, "SELECT title FROM articles WHERE id = 1"));
        Assert.Equal("CVE-2026-1234", Scalar(path, "SELECT cve_id FROM cve_items WHERE id = 1"));
    }

    [Fact]
    public void AddRemotePersonnelSiteKindPreservesRowsAndEquipmentReferencesAndDownMapsToCampus()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261228120000_AddLlmThinkingMode");
        }

        Execute(path, """
            INSERT INTO monitored_locations (id, name, lat, lon) VALUES (1, 'Hut', 34, -92);
            INSERT INTO personnel (id, name, email, status, site_kind, site_id, created_at, updated_at)
                VALUES (1, 'Pat', 'pat@example.com', 'AVAILABLE', 'SITE', 1, '2026-12-01', '2026-12-01');
            INSERT INTO equipment (name, category, status, status_description, location_kind, tech_id, created_at, updated_at)
                VALUES ('Radio', 'MOBILE_GENERATOR', 'DEPLOYED', 'With tech', 'TECH', 1, '2026-12-01', '2026-12-01');
            """);

        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261229201511_AddInfrastructureStabilityDevices");
        }

        Assert.Equal("SITE|1", Scalar(path, "SELECT site_kind || '|' || site_id FROM personnel WHERE id = 1"));
        Assert.Equal(1L, Scalar(path, "SELECT count(*) FROM equipment WHERE tech_id = 1"));
        Assert.Throws<SqliteException>(() => ExecuteWithForeignKeys(path, "DELETE FROM personnel WHERE id = 1"));
        Execute(path, "UPDATE personnel SET site_kind = 'REMOTE', site_id = NULL WHERE id = 1");
        Assert.Throws<SqliteException>(() => Execute(path, "UPDATE personnel SET site_id = 1 WHERE id = 1"));

        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261228120000_AddLlmThinkingMode");
        }

        Assert.Equal("CAMPUS|", Scalar(path, "SELECT site_kind || '|' || coalesce(site_id, '') FROM personnel WHERE id = 1"));
        Assert.Equal(1L, Scalar(path, "SELECT count(*) FROM equipment WHERE tech_id = 1"));
        Assert.Throws<SqliteException>(() => ExecuteWithForeignKeys(path, "DELETE FROM personnel WHERE id = 1"));
    }

    [Fact]
    public async Task BriefThinkingOverridesAreNullableReversibleAndPreserveTheGlobalMode()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261229201511_AddInfrastructureStabilityDevices");
        }

        var settings = new SqliteAiSmtpSettingsStore(new SqliteConnectionFactory($"sqlite:///{path}"));
        await settings.SaveAsync(
            new AiSmtpSettingsUpdate(
                null, null, null, null, null, null,
                null, null, null, null, null, null, null,
                new HashSet<string>(
                    [
                        "llm_enable_thinking",
                        "llm_regional_weather_brief_enable_thinking",
                        "llm_global_brief_enable_thinking",
                    ],
                    StringComparer.Ordinal),
                LlmEnableThinking: true,
                LlmRegionalWeatherBriefEnableThinking: false,
                LlmGlobalBriefEnableThinking: true),
            CancellationToken.None);

        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261228130000_AddRemotePersonnelSiteKind");
        }

        Assert.Equal(1L, Scalar(path, "SELECT llm_enable_thinking FROM system_config"));
        Assert.Equal(0L, Scalar(path, """
            SELECT count(*) FROM pragma_table_info('system_config')
            WHERE name IN (
                'llm_regional_weather_brief_enable_thinking',
                'llm_global_brief_enable_thinking',
                'llm_unified_brief_enable_thinking',
                'llm_internal_brief_enable_thinking',
                'llm_resource_brief_enable_thinking',
                'llm_infrastructure_stability_brief_enable_thinking')
            """));

        DatabaseMigrator.Migrate(path);
        Assert.Equal(1L, Scalar(path, "SELECT llm_enable_thinking FROM system_config"));
        Assert.Equal(DBNull.Value, Scalar(path, "SELECT llm_regional_weather_brief_enable_thinking FROM system_config"));
        Assert.Equal(DBNull.Value, Scalar(path, "SELECT llm_unified_brief_enable_thinking FROM system_config"));
        Assert.Equal(DBNull.Value, Scalar(path, "SELECT llm_infrastructure_stability_brief_enable_thinking FROM system_config"));
    }

    [Fact]
    public void CrewGroupMigrationDoesNotSeedLegacyCrewTypes()
    {
        var path = NewPath();
        DatabaseMigrator.Migrate(path);
        using var context = NocIfcDbContext.Create(path);

        DatabaseSeeder.Seed(context, new SeedOptions("test-admin-password", null, false), NullLogger.Instance);

        Assert.Empty(context.FiberIncidentCompanies);
        Assert.Empty(context.FiberIncidentCrewTypes);
        Assert.Empty(context.FiberIncidentCrewGroups);
    }

    [Fact]
    public void MoveCrewTypeContactsMigrationCopiesContactsToEveryMatchingIncidentGroup()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261218203500_AddCrewTypeLeadContacts");
        }

        Execute(path, """
            INSERT INTO fiber_incident_companies (id, name, created_at_utc, updated_at_utc)
            VALUES (1, 'FiberCo', '2026-12-01', '2026-12-01');
            INSERT INTO fiber_incident_crew_types
                (id, company_id, name, lead_name, phone, email, created_at_utc, updated_at_utc)
            VALUES
                (10, 1, 'Splicing', 'Crew Lead', '501-555-0101', 'lead@example.com', '2026-12-01', '2026-12-01'),
                (11, 1, 'Unused', 'Unused Lead', '501-555-0199', 'unused@example.com', '2026-12-01', '2026-12-01');
            INSERT INTO fiber_incidents
                (id, status, started_at_utc, a_location, z_location, start_splice_id, end_splice_id,
                 on_site_contact_name, route_state, created_at_utc, updated_at_utc)
            VALUES
                (1, 'ACTIVE', '2026-12-01', 'A', 'Z', 'S-1', 'S-2', 'NOC', 'PENDING', '2026-12-01', '2026-12-01'),
                (2, 'ACTIVE', '2026-12-02', 'B', 'Y', 'S-3', 'S-4', 'NOC', 'PENDING', '2026-12-02', '2026-12-02');
            INSERT INTO fiber_incident_crew_groups
                (id, incident_id, crew_type_id, company_name_snapshot, crew_type_name_snapshot, crew_count,
                 lead_names_json, created_at_utc, updated_at_utc)
            VALUES
                (100, 1, 10, 'FiberCo', 'Splicing', 2, '["Roster One"]', '2026-12-01', '2026-12-01'),
                (101, 2, 10, 'FiberCo', 'Splicing', 1, '["Roster Two"]', '2026-12-02', '2026-12-02');
            """);

        DatabaseMigrator.Migrate(path);

        Assert.Equal("Crew Lead|501-555-0101|lead@example.com",
            Scalar(path, """
                SELECT lead_name || '|' || phone || '|' || email
                FROM fiber_incident_crew_groups WHERE id = 100
                """));
        Assert.Equal("Crew Lead|501-555-0101|lead@example.com",
            Scalar(path, """
                SELECT lead_name || '|' || phone || '|' || email
                FROM fiber_incident_crew_groups WHERE id = 101
                """));
        Assert.Equal(0L, Scalar(path, """
            SELECT count(*) FROM fiber_incident_crew_groups WHERE crew_type_id = 11
            """));
        Assert.Equal(2L, Scalar(path, "SELECT count(*) FROM fiber_incident_crew_types"));
    }

    private static readonly string[] RemovedGmailColumns =
    [
        "active_smtp_provider", "gmail_smtp_client_id", "gmail_smtp_client_secret", "gmail_smtp_enabled",
        "gmail_smtp_password", "gmail_smtp_refresh_token", "gmail_smtp_sender", "gmail_smtp_username",
    ];

    private static readonly string[] RetiredElasticColumns =
    [
        "elastic_api_key", "elastic_ca_certs", "elastic_max_results",
        "elastic_request_timeout", "elastic_url", "elastic_verify_certs",
    ];

    // AddResourceManagement: equipment and personnel with RESTRICT foreign keys to sites and techs.
    // ResourcePermanentInstallAndHomeBase: equipment.is_permanent and system_config.resource_home_base_site_id.
    // SplitPersonnelContact: personnel.contact became optional personnel.email and personnel.phone.
    private static readonly string[] ResourceManagementLines =
    [
        "autoincrement equipment",
        "autoincrement personnel",
        "column equipment.category type=VARCHAR(32) notnull=1 default=null pk=0",
        "column equipment.created_at type=DATETIME notnull=1 default=null pk=0",
        "column equipment.id type=INTEGER notnull=1 default=null pk=1",
        "column equipment.is_permanent type=BOOLEAN notnull=1 default=0 pk=0",
        "column equipment.location_kind type=VARCHAR(16) notnull=1 default=null pk=0",
        "column equipment.name type=VARCHAR(128) notnull=1 default=null pk=0",
        "column equipment.offsite_custodian type=VARCHAR(255) notnull=0 default=null pk=0",
        "column equipment.site_id type=INTEGER notnull=0 default=null pk=0",
        "column equipment.status type=VARCHAR(16) notnull=1 default=null pk=0",
        "column equipment.status_description type=TEXT notnull=1 default=null pk=0",
        "column equipment.tech_id type=INTEGER notnull=0 default=null pk=0",
        "column equipment.updated_at type=DATETIME notnull=1 default=null pk=0",
        "column equipment.updated_by type=VARCHAR notnull=0 default=null pk=0",
        "column personnel.email type=VARCHAR(254) notnull=0 default=null pk=0",
        "column personnel.phone type=VARCHAR(64) notnull=0 default=null pk=0",
        "column personnel.created_at type=DATETIME notnull=1 default=null pk=0",
        "column personnel.id type=INTEGER notnull=1 default=null pk=1",
        "column personnel.name type=VARCHAR(128) notnull=1 default=null pk=0",
        "column personnel.site_id type=INTEGER notnull=0 default=null pk=0",
        "column personnel.site_kind type=VARCHAR(16) notnull=1 default=null pk=0",
        "column personnel.status type=VARCHAR(16) notnull=1 default=null pk=0",
        "column personnel.updated_at type=DATETIME notnull=1 default=null pk=0",
        "column personnel.updated_by type=VARCHAR notnull=0 default=null pk=0",
        "fk equipment(site_id) -> monitored_locations(id) on_update=NO ACTION on_delete=RESTRICT",
        "fk equipment(tech_id) -> personnel(id) on_update=NO ACTION on_delete=RESTRICT",
        "fk personnel(site_id) -> monitored_locations(id) on_update=NO ACTION on_delete=RESTRICT",
        "index equipment(site_id) unique=0 origin=c",
        "index equipment(tech_id) unique=0 origin=c",
        "index personnel(site_id) unique=0 origin=c",
        "table equipment",
        "table personnel",
        "column system_config.resource_home_base_site_id type=INTEGER notnull=0 default=null pk=0",
    ];

    // AddPersonnelOffDutyExpiry: Central-time end instant for automatic OFF_DUTY return.
    private static readonly string[] PersonnelOffDutyExpiryLines =
    [
        "column personnel.off_duty_until type=DATETIME notnull=0 default=null pk=0",
    ];

    // AddDashboardMetricHistory: hourly peaks of the Operational dashboard metrics.
    private static readonly string[] DashboardMetricHistoryLines =
    [
        "autoincrement dashboard_metric_history",
        "column dashboard_metric_history.cloud_count type=INTEGER notnull=1 default=0 pk=0",
        "column dashboard_metric_history.cve_count type=INTEGER notnull=1 default=0 pk=0",
        "column dashboard_metric_history.hazard_count type=INTEGER notnull=1 default=0 pk=0",
        "column dashboard_metric_history.id type=INTEGER notnull=1 default=null pk=1",
        "column dashboard_metric_history.recorded_hour type=DATETIME notnull=1 default=null pk=0",
        "column dashboard_metric_history.rss_count type=INTEGER notnull=1 default=0 pk=0",
        "index dashboard_metric_history(recorded_hour) unique=1 origin=c",
        "table dashboard_metric_history",
    ];

    // AddResourceSiteStatus: Resource Allocation's own per-site status, deleted with its site.
    private static readonly string[] ResourceSiteStatusLines =
    [
        "column resource_site_statuses.site_id type=INTEGER notnull=1 default=null pk=1",
        "column resource_site_statuses.status type=VARCHAR(16) notnull=1 default=null pk=0",
        "column resource_site_statuses.updated_at type=DATETIME notnull=1 default=null pk=0",
        "column resource_site_statuses.updated_by type=VARCHAR notnull=0 default=null pk=0",
        "fk resource_site_statuses(site_id) -> monitored_locations(id) on_update=NO ACTION on_delete=CASCADE",
        "table resource_site_statuses",
    ];

    // AddReadinessBrief: the latest Resource Allocation readiness brief and its time.
    private static readonly string[] ReadinessBriefLines =
    [
        "column system_config.readiness_brief type=TEXT notnull=0 default=null pk=0",
        "column system_config.readiness_brief_time type=DATETIME notnull=0 default=null pk=0",
    ];

    // AddEquipmentCategories: administrator-managed equipment types replace the category CHECK.
    private static readonly string[] EquipmentCategoryLines =
    [
        "column equipment_categories.key type=VARCHAR(32) notnull=1 default=null pk=1",
        "column equipment_categories.label type=VARCHAR(64) notnull=1 default=null pk=0",
        "column equipment_categories.sort_order type=INTEGER notnull=1 default=null pk=0",
        "fk equipment(category) -> equipment_categories(key) on_update=NO ACTION on_delete=RESTRICT",
        "index equipment(category) unique=0 origin=c",
        "index equipment_categories(key) unique=1 origin=pk",
        "table equipment_categories",
    ];

    // AddUserClock24h: each user's starting status-bar clock format.
    private static readonly string[] UserClockLines =
    [
        "column users.clock_24h type=BOOLEAN notnull=1 default=0 pk=0",
    ];

    // AddSapStatusFeedUrl: administrator override for the SAP tenant status feed.
    private static readonly string[] SapStatusFeedLines =
    [
        "column system_config.sap_status_feed_url type=TEXT notnull=0 default=null pk=0",
    ];

    // AddUserFavorites: each user's sidebar-starred pages and tabs.
    private static readonly string[] UserFavoritesLines =
    [
        "column users.favorites type=TEXT notnull=0 default=null pk=0",
    ];

    // AddBrandingSettings: administrator-configured app/report names, icons, colors, and PDF marks.
    private static readonly string[] BrandingSettingsLines =
    [
        "column system_config.branding_settings_json type=TEXT notnull=0 default=null pk=0",
    ];

    // AddArticleScoringAndSourceSync: explicit article assessment, neutral feed tier, and source poll state.
    private static readonly string[] ArticleScoringLines =
    [
        "column articles.legacy_score type=FLOAT notnull=0 default=null pk=0",
        "column articles.manual_score_boost type=INTEGER notnull=1 default=0 pk=0",
        "column articles.score_assessed_at type=DATETIME notnull=0 default=null pk=0",
        "column articles.score_base type=FLOAT notnull=0 default=null pk=0",
        "column articles.score_details_json type=TEXT notnull=0 default=null pk=0",
        "column articles.score_method_version type=INTEGER notnull=0 default=null pk=0",
        "column articles.score_status type=TEXT notnull=1 default='legacy' pk=0",
        "column feed_sources.reliability_tier type=TEXT notnull=1 default='unknown' pk=0",
        "column internal_risk_snapshots.scoring_details_json type=TEXT notnull=0 default=null pk=0",
        "column threat_source_sync_state.items_added type=INTEGER notnull=0 default=null pk=0",
        "column threat_source_sync_state.items_seen type=INTEGER notnull=0 default=null pk=0",
        "column threat_source_sync_state.last_attempt_at type=DATETIME notnull=1 default=null pk=0",
        "column threat_source_sync_state.last_duration_ms type=INTEGER notnull=0 default=null pk=0",
        "column threat_source_sync_state.last_failure_kind type=TEXT notnull=0 default=null pk=0",
        "column threat_source_sync_state.last_http_status type=INTEGER notnull=0 default=null pk=0",
        "column threat_source_sync_state.last_success_at type=DATETIME notnull=0 default=null pk=0",
        "column threat_source_sync_state.source_key type=TEXT notnull=1 default=null pk=1",
        "column threat_source_sync_state.source_kind type=TEXT notnull=1 default=null pk=0",
        "index threat_source_sync_state(source_key) unique=1 origin=pk",
        "table threat_source_sync_state",
    ];

    // ConvertToRoleBasedAccess: legacy grant lists and users.role replaced by role tables.
    private static readonly string[] RemovedRoleLines =
    [
        "column roles.allowed_actions type=JSON notnull=0 default=null pk=0",
        "column roles.allowed_pages type=JSON notnull=0 default=null pk=0",
        "column roles.allowed_site_types type=JSON notnull=0 default=null pk=0",
        "column users.role type=VARCHAR notnull=0 default=null pk=0",
        "index users(role) unique=0 origin=c",
    ];

    private static readonly string[] RoleBasedAccessLines =
    [
        "column role_permissions.permission_id type=VARCHAR(128) notnull=1 default=null pk=2",
        "column role_permissions.role_id type=INTEGER notnull=1 default=null pk=1",
        "column role_site_types.role_id type=INTEGER notnull=1 default=null pk=1",
        "column role_site_types.site_type type=VARCHAR notnull=1 default=null pk=2",
        "column user_roles.role_id type=INTEGER notnull=1 default=null pk=2",
        "column user_roles.user_id type=INTEGER notnull=1 default=null pk=1",
        "fk role_permissions(role_id) -> roles(id) on_update=NO ACTION on_delete=CASCADE",
        "fk role_site_types(role_id) -> roles(id) on_update=NO ACTION on_delete=CASCADE",
        "fk user_roles(role_id) -> roles(id) on_update=NO ACTION on_delete=RESTRICT",
        "fk user_roles(user_id) -> users(id) on_update=NO ACTION on_delete=CASCADE",
        "index role_permissions(permission_id) unique=0 origin=c",
        "index role_permissions(role_id,permission_id) unique=1 origin=pk",
        "index role_site_types(role_id,site_type) unique=1 origin=pk",
        "index user_roles(role_id) unique=0 origin=c",
        "index user_roles(user_id,role_id) unique=1 origin=pk",
        "table role_permissions",
        "table role_site_types",
        "table user_roles",
    ];

    // AddCloudMaintenanceWindow: provider maintenance notices and their windows.
    private static readonly string[] CloudMaintenanceLines =
    [
        "column cloud_outages.is_maintenance type=BOOLEAN notnull=1 default=0 pk=0",
        "column cloud_outages.window_end type=DATETIME notnull=0 default=null pk=0",
        "column cloud_outages.window_start type=DATETIME notnull=0 default=null pk=0",
    ];

    // AddFiberIncidentGisSettings: write-only GIS links/credential and settings update metadata.
    private static readonly string[] GisLinkSettingsLines =
    [
        "column system_config.gis_credential_json type=TEXT notnull=0 default=null pk=0",
        "column system_config.gis_links_json type=TEXT notnull=0 default=null pk=0",
        "column system_config.updated_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column system_config.updated_by type=VARCHAR notnull=0 default=null pk=0",
    ];

    // FiberIncidentCore: active incidents, GIS route snapshots, circuit/crew snapshots, and timeline.
    private static readonly string[] FiberIncidentCoreLines =
    [
        "autoincrement fiber_incident_circuits",
        "autoincrement fiber_incident_crew_identities",
        "autoincrement fiber_incident_crews",
        "autoincrement fiber_incident_route_points",
        "autoincrement fiber_incident_routes",
        "autoincrement fiber_incident_sections",
        "autoincrement fiber_incident_timeline",
        "autoincrement fiber_incidents",
        "column fiber_incident_circuits.a_location type=VARCHAR(250) notnull=1 default=null pk=0",
        "column fiber_incident_circuits.circuit_network_order_id type=VARCHAR(200) notnull=1 default=null pk=0",
        "column fiber_incident_circuits.company type=VARCHAR(200) notnull=1 default=null pk=0",
        "column fiber_incident_circuits.display_order type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_circuits.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_circuits.incident_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_circuits.source_directory_id type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_circuits.z_location type=VARCHAR(250) notnull=1 default=null pk=0",
        "column fiber_incident_crew_identities.company_name type=VARCHAR(128) notnull=0 default=null pk=0",
        "column fiber_incident_crew_identities.created_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_crew_identities.created_by type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_crew_identities.crew_name type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_crew_identities.crew_type type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incident_crew_identities.email type=VARCHAR(254) notnull=0 default=null pk=0",
        "column fiber_incident_crew_identities.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_crew_identities.lead_name type=VARCHAR(128) notnull=0 default=null pk=0",
        "column fiber_incident_crew_identities.phone type=VARCHAR(64) notnull=0 default=null pk=0",
        "column fiber_incident_crew_identities.updated_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_crews.company_name type=VARCHAR(128) notnull=0 default=null pk=0",
        "column fiber_incident_crews.created_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_crews.created_by type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_crews.crew_identity_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_crews.crew_name type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_crews.crew_type type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incident_crews.dispatched_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_crews.email type=VARCHAR(254) notnull=0 default=null pk=0",
        "column fiber_incident_crews.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_crews.incident_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_crews.lead_name type=VARCHAR(128) notnull=0 default=null pk=0",
        "column fiber_incident_crews.on_site_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_crews.phone type=VARCHAR(64) notnull=0 default=null pk=0",
        "column fiber_incident_crews.work_completed_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_crews.work_started_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_route_points.geometry_geojson type=TEXT notnull=1 default=null pk=0",
        "column fiber_incident_route_points.gis_feature_id type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_route_points.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_route_points.incident_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_route_points.kind type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incident_route_points.name type=VARCHAR(255) notnull=1 default=null pk=0",
        "column fiber_incident_route_points.on_span_id type=VARCHAR(128) notnull=0 default=null pk=0",
        "column fiber_incident_route_points.route_snapshot_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_route_points.sequence type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_route_points.source_revision type=VARCHAR notnull=0 default=null pk=0",
        "column fiber_incident_route_spans.incident_section_id type=INTEGER notnull=1 default=null pk=2",
        "column fiber_incident_route_spans.route_snapshot_id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_route_spans.sequence type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_routes.end_splice_id type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_routes.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_routes.incident_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_routes.kind type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incident_routes.retrieved_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_routes.route_state type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incident_routes.source_link_id type=VARCHAR notnull=0 default=null pk=0",
        "column fiber_incident_routes.source_link_name_snapshot type=VARCHAR(255) notnull=0 default=null pk=0",
        "column fiber_incident_routes.source_revision type=VARCHAR notnull=0 default=null pk=0",
        "column fiber_incident_routes.start_splice_id type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_routes.total_measured_length_m type=FLOAT notnull=0 default=null pk=0",
        "column fiber_incident_sections.from_node_id type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_sections.geometry_geojson type=TEXT notnull=1 default=null pk=0",
        "column fiber_incident_sections.gis_span_id type=VARCHAR notnull=1 default=null pk=0",
        "column fiber_incident_sections.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_sections.incident_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_sections.measured_length_m type=FLOAT notnull=0 default=null pk=0",
        "column fiber_incident_sections.name type=VARCHAR(255) notnull=1 default=null pk=0",
        "column fiber_incident_sections.restoration_state type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incident_sections.restored_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_sections.restored_by type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_sections.source_revision type=VARCHAR notnull=0 default=null pk=0",
        "column fiber_incident_sections.to_node_id type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_timeline.actor_display_name type=VARCHAR(128) notnull=0 default=null pk=0",
        "column fiber_incident_timeline.actor_user_id type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_timeline.body type=TEXT notnull=0 default=null pk=0",
        "column fiber_incident_timeline.communication_id type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_timeline.crew_assignment_id type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_timeline.event_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_timeline.event_type type=VARCHAR(32) notnull=1 default=null pk=0",
        "column fiber_incident_timeline.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_timeline.incident_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_timeline.range_end_splice_id type=VARCHAR(128) notnull=0 default=null pk=0",
        "column fiber_incident_timeline.range_start_splice_id type=VARCHAR(128) notnull=0 default=null pk=0",
        "column fiber_incident_timeline.recorded_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_timeline.route_snapshot_id type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_timeline.section_id type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incidents.a_location type=VARCHAR(255) notnull=1 default=null pk=0",
        "column fiber_incidents.ai_brief type=TEXT notnull=0 default=null pk=0",
        "column fiber_incidents.ai_brief_generated_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incidents.closed_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incidents.closed_by type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incidents.closure_brief type=VARCHAR(20000) notnull=0 default=null pk=0",
        "column fiber_incidents.closure_brief_generated_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incidents.closure_reason type=VARCHAR(2000) notnull=0 default=null pk=0",
        "column fiber_incidents.created_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incidents.created_by type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incidents.end_splice_id type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incidents.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incidents.on_site_contact_email type=VARCHAR(254) notnull=0 default=null pk=0",
        "column fiber_incidents.on_site_contact_name type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incidents.on_site_contact_phone type=VARCHAR(64) notnull=0 default=null pk=0",
        "column fiber_incidents.route_retrieved_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incidents.route_source_revision type=VARCHAR notnull=0 default=null pk=0",
        "column fiber_incidents.route_state type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incidents.start_splice_id type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incidents.started_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incidents.status type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incidents.updated_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incidents.z_location type=VARCHAR(255) notnull=1 default=null pk=0",
        "fk fiber_incident_circuits(incident_id) -> fiber_incidents(id) on_update=NO ACTION on_delete=CASCADE",
        "fk fiber_incident_crews(crew_identity_id) -> fiber_incident_crew_identities(id) on_update=NO ACTION on_delete=RESTRICT",
        "fk fiber_incident_crews(incident_id) -> fiber_incidents(id) on_update=NO ACTION on_delete=CASCADE",
        "fk fiber_incident_route_points(incident_id) -> fiber_incidents(id) on_update=NO ACTION on_delete=CASCADE",
        "fk fiber_incident_route_points(route_snapshot_id) -> fiber_incident_routes(id) on_update=NO ACTION on_delete=CASCADE",
        "fk fiber_incident_route_spans(incident_section_id) -> fiber_incident_sections(id) on_update=NO ACTION on_delete=CASCADE",
        "fk fiber_incident_route_spans(route_snapshot_id) -> fiber_incident_routes(id) on_update=NO ACTION on_delete=CASCADE",
        "fk fiber_incident_routes(incident_id) -> fiber_incidents(id) on_update=NO ACTION on_delete=CASCADE",
        "fk fiber_incident_sections(incident_id) -> fiber_incidents(id) on_update=NO ACTION on_delete=CASCADE",
        "fk fiber_incident_timeline(incident_id) -> fiber_incidents(id) on_update=NO ACTION on_delete=CASCADE",
        "index fiber_incident_circuits(incident_id,display_order) unique=0 origin=c",
        "index fiber_incident_crew_identities(crew_type) unique=0 origin=c",
        "index fiber_incident_crews(crew_identity_id) unique=0 origin=c",
        "index fiber_incident_crews(incident_id) unique=0 origin=c",
        "index fiber_incident_route_points(route_snapshot_id,sequence) unique=0 origin=c",
        "index fiber_incident_route_spans(route_snapshot_id,incident_section_id) unique=1 origin=pk",
        "index fiber_incident_route_spans(route_snapshot_id,sequence) unique=1 origin=c",
        "index fiber_incident_routes(incident_id,kind) unique=0 origin=c",
        "index fiber_incident_sections(incident_id,gis_span_id) unique=1 origin=c",
        "index fiber_incident_timeline(incident_id,event_at_utc) unique=0 origin=c",
        "index fiber_incidents(closed_at_utc) unique=0 origin=c",
        "index fiber_incidents(started_at_utc) unique=0 origin=c",
        "index fiber_incidents(status) unique=0 origin=c",
        "table fiber_incident_circuits",
        "table fiber_incident_crew_identities",
        "table fiber_incident_crews",
        "table fiber_incident_route_points",
        "table fiber_incident_route_spans",
        "table fiber_incident_routes",
        "table fiber_incident_sections",
        "table fiber_incident_timeline",
        "table fiber_incidents",
    ];

    // AddFiberIncidentCommunications: reviewed incident drafts and company-scoped delivery outcomes.
    private static readonly string[] FiberIncidentCommunicationLines =
    [
        "autoincrement fiber_incident_communication_deliveries",
        "autoincrement fiber_incident_communications",
        "column fiber_incident_communication_deliveries.communication_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_communication_deliveries.company type=VARCHAR(200) notnull=0 default=null pk=0",
        "column fiber_incident_communication_deliveries.delivery_id type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_communication_deliveries.failure_detail type=VARCHAR(1000) notnull=0 default=null pk=0",
        "column fiber_incident_communication_deliveries.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_communication_deliveries.operational_email_id type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_communication_deliveries.recipient_snapshot_json type=TEXT notnull=1 default=null pk=0",
        "column fiber_incident_communication_deliveries.sent_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_communication_deliveries.status type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incident_communications.body type=TEXT notnull=1 default=null pk=0",
        "column fiber_incident_communications.created_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_communications.created_by type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_communications.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_communications.incident_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_communications.recipient_snapshot_json type=TEXT notnull=1 default=null pk=0",
        "column fiber_incident_communications.state type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incident_communications.subject type=VARCHAR(250) notnull=1 default=null pk=0",
        "column fiber_incident_communications.updated_at_utc type=DATETIME notnull=1 default=null pk=0",
        "fk fiber_incident_communication_deliveries(communication_id) -> fiber_incident_communications(id) on_update=NO ACTION on_delete=CASCADE",
        "fk fiber_incident_communications(incident_id) -> fiber_incidents(id) on_update=NO ACTION on_delete=CASCADE",
        "index fiber_incident_communication_deliveries(communication_id) unique=0 origin=c",
        "index fiber_incident_communications(incident_id,created_at_utc) unique=0 origin=c",
        "table fiber_incident_communication_deliveries",
        "table fiber_incident_communications",
    ];

    // AddFiberIncidentArtifacts: the bounded close-out KMZ snapshot.
    private static readonly string[] FiberIncidentArtifactLines =
    [
        "autoincrement fiber_incident_artifacts",
        "column fiber_incident_artifacts.byte_count type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_artifacts.content_bytes type=BLOB notnull=0 default=null pk=0",
        "column fiber_incident_artifacts.filename type=VARCHAR(255) notnull=1 default=null pk=0",
        "column fiber_incident_artifacts.generated_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_artifacts.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_artifacts.incident_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_artifacts.media_type type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_artifacts.sha256 type=VARCHAR(64) notnull=0 default=null pk=0",
        "column fiber_incident_artifacts.source_revision type=VARCHAR notnull=0 default=null pk=0",
        "column fiber_incident_artifacts.status type=VARCHAR(16) notnull=1 default=null pk=0",
        "column fiber_incident_artifacts.type type=VARCHAR(16) notnull=1 default=null pk=0",
        "fk fiber_incident_artifacts(incident_id) -> fiber_incidents(id) on_update=NO ACTION on_delete=CASCADE",
        "index fiber_incident_artifacts(incident_id,type) unique=1 origin=c",
        "table fiber_incident_artifacts",
    ];

    // AddResourceSiteStatusNote: the operator's comment on a Resource Allocation site status.
    private static readonly string[] ResourceSiteNoteLines =
    [
        "column resource_site_statuses.note type=VARCHAR(500) notnull=0 default=null pk=0",
    ];

    // FiberNetworkDatabaseSettings: read-only SQL Server connection, password, and table mappings.
    private static readonly string[] FiberNetworkDatabaseSettingsLines =
    [
        "column system_config.fiber_network_database_config_json type=TEXT notnull=0 default=null pk=0",
        "column system_config.fiber_network_database_password type=TEXT notnull=0 default=null pk=0",
        "column system_config.fiber_network_database_tables_json type=TEXT notnull=0 default=null pk=0",
    ];

    // FiberIncidentSectionSpanLabels: source span number and section saved with each affected span.
    private static readonly string[] FiberIncidentSectionSpanLabelLines =
    [
        "column fiber_incident_sections.section type=VARCHAR(128) notnull=0 default=null pk=0",
        "column fiber_incident_sections.span_number type=VARCHAR(128) notnull=0 default=null pk=0",
    ];

    // MoveCrewTypeContactsToIncidentGroups: contact fields belong to each incident group.
    private static readonly string[] FiberIncidentCrewGroupContactLines =
    [
        "column fiber_incident_crew_groups.email type=VARCHAR(254) notnull=0 default=null pk=0",
        "column fiber_incident_crew_groups.lead_name type=VARCHAR(128) notnull=0 default=null pk=0",
        "column fiber_incident_crew_groups.phone type=VARCHAR(64) notnull=0 default=null pk=0",
    ];

    // FiberIncidentCrewGroups: editable company/type directories and incident-owned counted staffing snapshots.
    private static readonly string[] FiberIncidentCrewGroupLines =
    [
        "autoincrement fiber_incident_companies",
        "autoincrement fiber_incident_crew_groups",
        "autoincrement fiber_incident_crew_types",
        "column fiber_incident_companies.created_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_companies.created_by type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_companies.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_companies.name type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_companies.updated_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_companies.updated_by type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_crew_groups.company_name_snapshot type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_crew_groups.created_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_crew_groups.created_by type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_crew_groups.crew_count type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_crew_groups.crew_type_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_crew_groups.crew_type_name_snapshot type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_crew_groups.dispatched_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_crew_groups.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_crew_groups.incident_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_crew_groups.lead_names_json type=TEXT notnull=1 default=null pk=0",
        "column fiber_incident_crew_groups.on_site_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_crew_groups.released_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_crew_groups.updated_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_crew_groups.updated_by type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_crew_groups.work_completed_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_crew_groups.work_started_at_utc type=DATETIME notnull=0 default=null pk=0",
        "column fiber_incident_crew_types.company_id type=INTEGER notnull=1 default=null pk=0",
        "column fiber_incident_crew_types.created_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_crew_types.created_by type=INTEGER notnull=0 default=null pk=0",
        "column fiber_incident_crew_types.id type=INTEGER notnull=1 default=null pk=1",
        "column fiber_incident_crew_types.name type=VARCHAR(128) notnull=1 default=null pk=0",
        "column fiber_incident_crew_types.updated_at_utc type=DATETIME notnull=1 default=null pk=0",
        "column fiber_incident_crew_types.updated_by type=INTEGER notnull=0 default=null pk=0",
        "fk fiber_incident_crew_groups(crew_type_id) -> fiber_incident_crew_types(id) on_update=NO ACTION on_delete=RESTRICT",
        "fk fiber_incident_crew_groups(incident_id) -> fiber_incidents(id) on_update=NO ACTION on_delete=CASCADE",
        "fk fiber_incident_crew_types(company_id) -> fiber_incident_companies(id) on_update=NO ACTION on_delete=RESTRICT",
        "index fiber_incident_companies(name) unique=1 origin=c",
        "index fiber_incident_crew_groups(crew_type_id) unique=0 origin=c",
        "index fiber_incident_crew_groups(incident_id,crew_type_id) unique=1 origin=c",
        "index fiber_incident_crew_types(company_id,name) unique=1 origin=c",
        "table fiber_incident_companies",
        "table fiber_incident_crew_groups",
        "table fiber_incident_crew_types",
    ];

    private static readonly string[] LlmCompletionCacheLines =
    [
        "column llm_completion_cache.completion_text type=TEXT notnull=1 default=null pk=0",
        "column llm_completion_cache.created_at_utc type=TEXT notnull=1 default=null pk=0",
        "column llm_completion_cache.expires_at_utc type=TEXT notnull=1 default=null pk=0",
        "column llm_completion_cache.fingerprint type=TEXT notnull=1 default=null pk=1",
        "column llm_completion_cache.finish_reason type=TEXT notnull=0 default=null pk=0",
        "column llm_completion_cache.model type=TEXT notnull=1 default=null pk=0",
        "column llm_completion_cache.provider type=TEXT notnull=1 default=null pk=0",
        "index llm_completion_cache(expires_at_utc) unique=0 origin=c",
        "index llm_completion_cache(fingerprint) unique=1 origin=pk",
        "table llm_completion_cache",
    ];

    private static readonly string[] LlmThinkingModeLines =
    [
        "column system_config.llm_enable_thinking type=BOOLEAN notnull=0 default=null pk=0",
    ];

    private static readonly string[] BriefLlmThinkingOverrideLines =
    [
        "column system_config.llm_global_brief_enable_thinking type=BOOLEAN notnull=0 default=null pk=0",
        "column system_config.llm_internal_brief_enable_thinking type=BOOLEAN notnull=0 default=null pk=0",
        "column system_config.llm_regional_weather_brief_enable_thinking type=BOOLEAN notnull=0 default=null pk=0",
        "column system_config.llm_resource_brief_enable_thinking type=BOOLEAN notnull=0 default=null pk=0",
        "column system_config.llm_unified_brief_enable_thinking type=BOOLEAN notnull=0 default=null pk=0",
    ];

    private static readonly string[] InfrastructureStabilityBriefThinkingOverrideLines =
    [
        "column system_config.llm_infrastructure_stability_brief_enable_thinking type=BOOLEAN notnull=0 default=null pk=0",
    ];

    // AddInfrastructureStability: hourly SolarWinds stability imports for the Global Dashboards Infrastructure tab.
    private static readonly string[] InfrastructureStabilityLines =
    [
        "autoincrement infrastructure_stability",
        "column infrastructure_stability.availability type=FLOAT notnull=1 default=null pk=0",
        "column infrastructure_stability.device_id type=INTEGER notnull=0 default=null pk=0",
        "column infrastructure_stability.id type=INTEGER notnull=1 default=null pk=1",
        "column infrastructure_stability.metric type=VARCHAR(32) notnull=1 default=null pk=0",
        "column infrastructure_stability.packet_loss type=FLOAT notnull=0 default=null pk=0",
        "column infrastructure_stability.percent_down type=FLOAT notnull=0 default=null pk=0",
        "column infrastructure_stability.response_time_ms type=FLOAT notnull=0 default=null pk=0",
        "column infrastructure_stability.sampled_at type=DATETIME notnull=1 default=null pk=0",
        "fk infrastructure_stability(device_id) -> infrastructure_stability_devices(id) on_update=NO ACTION on_delete=CASCADE",
        "index infrastructure_stability(device_id,sampled_at) unique=1 origin=c",
        "index infrastructure_stability(sampled_at) unique=0 origin=c",
        "table infrastructure_stability",
        // AddInfrastructureStabilityDevices: each reported node or interface once, referenced by its hourly samples.
        "autoincrement infrastructure_stability_devices",
        "column infrastructure_stability_devices.description type=VARCHAR(255) notnull=1 default=null pk=0",
        "column infrastructure_stability_devices.id type=INTEGER notnull=1 default=null pk=1",
        "column infrastructure_stability_devices.interface type=VARCHAR(255) notnull=1 default=null pk=0",
        "column infrastructure_stability_devices.metric type=VARCHAR(32) notnull=1 default=null pk=0",
        "column infrastructure_stability_devices.node type=VARCHAR(255) notnull=1 default=null pk=0",
        "index infrastructure_stability_devices(metric,node,interface) unique=1 origin=c",
        "index infrastructure_stability_devices(node) unique=0 origin=c",
        "table infrastructure_stability_devices",
    ];

    // AddInfrastructureChangeRequests: the imported Helix change calendar for the Infrastructure tab.
    private static readonly string[] InfrastructureChangeRequestLines =
    [
        "autoincrement infrastructure_change_requests",
        "column infrastructure_change_requests.display_id type=VARCHAR(15) notnull=1 default=null pk=0",
        "column infrastructure_change_requests.end_at type=DATETIME notnull=0 default=null pk=0",
        "column infrastructure_change_requests.id type=INTEGER notnull=1 default=null pk=1",
        "column infrastructure_change_requests.imported_at type=DATETIME notnull=1 default=null pk=0",
        "column infrastructure_change_requests.risk_level type=INTEGER notnull=1 default=null pk=0",
        "column infrastructure_change_requests.start_at type=DATETIME notnull=0 default=null pk=0",
        "column infrastructure_change_requests.status type=VARCHAR(100) notnull=1 default=null pk=0",
        "column infrastructure_change_requests.summary type=TEXT notnull=1 default=null pk=0",
        "index infrastructure_change_requests(display_id) unique=1 origin=c",
        "table infrastructure_change_requests",
    ];

    private static readonly string[] InfrastructureMopLines =
    [
        "autoincrement infrastructure_mops",
        "column infrastructure_mops.created_at type=DATETIME notnull=1 default=null pk=0",
        "column infrastructure_mops.created_by type=VARCHAR(150) notnull=1 default=null pk=0",
        "column infrastructure_mops.description type=TEXT notnull=1 default=null pk=0",
        "column infrastructure_mops.id type=INTEGER notnull=1 default=null pk=1",
        "column infrastructure_mops.level type=VARCHAR(10) notnull=1 default=null pk=0",
        "column infrastructure_mops.mop_date type=DATE notnull=1 default=null pk=0",
        "column infrastructure_mops.source_email_id type=INTEGER notnull=0 default=null pk=0",
        "column infrastructure_mops.summary type=VARCHAR(1000) notnull=1 default=null pk=0",
        "column infrastructure_mops.work_orders type=VARCHAR(500) notnull=1 default=null pk=0",
        "index infrastructure_mops(mop_date) unique=0 origin=c",
        "index infrastructure_mops(source_email_id) unique=1 origin=c",
        "table infrastructure_mops",
    ];

    private static readonly string[] MicrosoftSsoLines =
    [
        "column microsoft_sso_flows.code_hash type=TEXT notnull=1 default=null pk=1",
        "column microsoft_sso_flows.binding_hash type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_flows.consumed_at type=TEXT notnull=0 default=null pk=0",
        "column microsoft_sso_flows.created_at type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_flows.expires_at type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_flows.failed_link_attempts type=INTEGER notnull=1 default=0 pk=0",
        "column microsoft_sso_flows.object_id type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_flows.tenant_id type=TEXT notnull=1 default=null pk=0",
        "index microsoft_sso_flows(code_hash) unique=1 origin=pk",
        "index microsoft_sso_flows(expires_at) unique=0 origin=c",
        "table microsoft_sso_flows",
        "column microsoft_sso_identities.linked_at type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_identities.object_id type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_identities.tenant_id type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_identities.user_id type=INTEGER notnull=1 default=null pk=1",
        "fk microsoft_sso_identities(user_id) -> users(id) on_update=NO ACTION on_delete=CASCADE",
        "index microsoft_sso_identities(tenant_id,object_id) unique=1 origin=c",
        "table microsoft_sso_identities",
        "column microsoft_sso_settings.client_id type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_settings.client_secret type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_settings.enabled type=INTEGER notnull=1 default=null pk=0",
        "column microsoft_sso_settings.id type=INTEGER notnull=1 default=null pk=1",
        "column microsoft_sso_settings.redirect_uri type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_settings.tenant_id type=TEXT notnull=1 default=null pk=0",
        "column microsoft_sso_settings.updated_at type=TEXT notnull=1 default=null pk=0",
        "table microsoft_sso_settings",
    ];

    private static IReadOnlyList<string> LatestSchema() => SchemaSnapshot.AlembicBaseline()
        .Where(line => !RemovedGmailColumns.Any(column => line.StartsWith($"column system_config.{column} ", StringComparison.Ordinal)))
        .Where(line => !RetiredElasticColumns.Any(column => line.StartsWith($"column system_config.{column} ", StringComparison.Ordinal)))
        .Where(line => !line.Contains("elastic_events", StringComparison.Ordinal))
        .Where(line => !line.Contains("extracted_iocs", StringComparison.Ordinal))
        .Except(RemovedRoleLines, StringComparer.Ordinal)
        .Concat(RoleBasedAccessLines)
        .Concat(ResourceManagementLines)
        .Concat(PersonnelOffDutyExpiryLines)
        .Concat(DashboardMetricHistoryLines)
        .Concat(ResourceSiteStatusLines)
        .Concat(ReadinessBriefLines)
        .Concat(EquipmentCategoryLines)
        .Concat(UserClockLines)
        .Concat(SapStatusFeedLines)
        .Concat(UserFavoritesLines)
        .Concat(ArticleScoringLines)
        .Concat(CloudMaintenanceLines)
        .Concat(GisLinkSettingsLines)
        .Concat(BrandingSettingsLines)
        .Concat(FiberIncidentCoreLines)
        .Concat(FiberIncidentCommunicationLines)
        .Concat(FiberIncidentArtifactLines)
        .Concat(ResourceSiteNoteLines)
        .Concat(FiberNetworkDatabaseSettingsLines)
        .Concat(FiberIncidentSectionSpanLabelLines)
        .Concat(FiberIncidentCrewGroupLines)
        .Concat(FiberIncidentCrewGroupContactLines)
        .Concat(LlmThinkingModeLines)
        .Concat(BriefLlmThinkingOverrideLines)
        .Concat(InfrastructureStabilityBriefThinkingOverrideLines)
        .Concat(LlmCompletionCacheLines)
        .Concat(InfrastructureStabilityLines)
        .Concat(InfrastructureChangeRequestLines)
        .Concat(InfrastructureMopLines)
        .Concat(MicrosoftSsoLines)
        .Append("autoincrement system_config")
        .Order(StringComparer.Ordinal)
        .ToArray();

    [Fact]
    public void ArticleScoringMigrationPreservesExistingEffectiveScoresAndAddsNeutralDefaults()
    {
        var path = NewPath();
        TestDatabases.CreateBaseline(path);
        Execute(path, """
            INSERT INTO articles (id, title, link, published_date, source, score, category, is_pinned)
            VALUES (7, 'Historical article', 'https://example.invalid/a', '2026-12-01 10:00:00.000000', 'Old Feed', 72.5, 'Cyber: Exploits & Vulns', 1);
            INSERT INTO feed_sources (id, url, name, is_active)
            VALUES (3, 'https://example.invalid/rss', 'Example', 1);
            """);

        DatabaseMigrator.Migrate(path);

        Assert.Equal(72.5d, (double)Scalar(path, "SELECT score FROM articles WHERE id = 7")!);
        Assert.Equal(72.5d, (double)Scalar(path, "SELECT legacy_score FROM articles WHERE id = 7")!);
        Assert.Equal("legacy", Scalar(path, "SELECT score_status FROM articles WHERE id = 7"));
        Assert.Equal(0L, Scalar(path, "SELECT manual_score_boost FROM articles WHERE id = 7"));
        Assert.Equal(DBNull.Value, Scalar(path, "SELECT score_base FROM articles WHERE id = 7"));
        Assert.Equal("Historical article|Old Feed|1",
            Scalar(path, "SELECT title || '|' || source || '|' || is_pinned FROM articles WHERE id = 7"));
        Assert.Equal("unknown", Scalar(path, "SELECT reliability_tier FROM feed_sources WHERE id = 3"));
    }

    [Fact]
    public void AlembicDatabaseIsAdoptedWithoutSchemaChangesAndIdempotently()
    {
        var path = AlembicDatabase();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.Keywords.Add(new Keyword { Word = "existing", Weight = 42 });
            context.SaveChanges();
        }

        DatabaseMigrator.Migrate(path);
        Assert.Empty(DatabaseMigrator.Migrate(path));

        Assert.Equal(LatestSchema(), SchemaSnapshot.Read(path));
        Assert.Equal(DatabaseMigrator.AdoptedAlembicRevision, Scalar(path, "SELECT version_num FROM alembic_version"));
        Assert.Equal(42L, Scalar(path, "SELECT weight FROM keywords WHERE word = 'existing'"));
        Assert.Equal(DatabaseMigrator.LatestMigrationId, Scalar(path, "SELECT max(MigrationId) FROM __EFMigrationsHistory"));
    }

    [Fact]
    public void RealDatabaseCopyIsAdopted()
    {
        var source = EntityFrameworkSchemaCompatibilityTests.DatabasePath();
        if (source is null || Scalar(source, "SELECT count(*) FROM sqlite_master WHERE name = 'alembic_version'") is 0L)
        {
            return; // No Alembic-managed database available locally.
        }
        if (!string.Equals(
            Scalar(source, "SELECT group_concat(version_num) FROM alembic_version") as string,
            DatabaseMigrator.AdoptedAlembicRevision,
            StringComparison.Ordinal))
        {
            return; // Older Alembic revisions are intentionally refused by DatabaseMigrator.
        }
        var path = NewPath();
        using (var from = new SqliteConnection($"Data Source={source};Mode=ReadOnly;Pooling=False"))
        using (var to = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            from.Open();
            to.Open();
            from.BackupDatabase(to);
        }
        if (Scalar(path, "SELECT count(*) FROM sqlite_master WHERE name = '__EFMigrationsHistory'") is 0L)
        {
            DatabaseMigrator.Migrate(path);
            Assert.Equal(LatestSchema(), SchemaSnapshot.Read(path));
        }
    }

    [Fact]
    public void UnsupportedAlembicRevisionIsRefusedUnchanged()
    {
        var path = AlembicDatabase();
        Execute(path, "UPDATE alembic_version SET version_num = '20261123_0023'");
        var error = Assert.Throws<InvalidOperationException>(() => DatabaseMigrator.Migrate(path));
        Assert.Contains("20261123_0023", error.Message);
        Assert.Equal(0L, Scalar(path, "SELECT count(*) FROM sqlite_master WHERE name = '__EFMigrationsHistory'"));
    }

    [Fact]
    public void AlembicDatabaseWithDifferentSchemaIsRefusedWithDiff()
    {
        var path = AlembicDatabase();
        Execute(path, "ALTER TABLE keywords ADD COLUMN surprise TEXT");
        var error = Assert.Throws<InvalidOperationException>(() => DatabaseMigrator.Migrate(path));
        Assert.Contains("+ column keywords.surprise", error.Message);
        Assert.Equal(0L, Scalar(path, "SELECT count(*) FROM sqlite_master WHERE name = '__EFMigrationsHistory'"));
    }

    [Fact]
    public void KnownLegacyAlembicShapeIsRepairedWithoutDroppingData()
    {
        var path = AlembicDatabase();
        Execute(path, """
            INSERT INTO crime_incidents (id, severity, is_alert_dispatched) VALUES ('crime-1', 'High', 0);
            INSERT INTO node_aliases (node_pattern, mapped_location_name) VALUES ('router-*', 'Main Office');
            CREATE TABLE jms_crime_incidents (id INTEGER PRIMARY KEY, message TEXT);
            INSERT INTO jms_crime_incidents VALUES (1, 'keep this legacy row');
            DROP INDEX ix_crime_incidents_is_alert_dispatched;
            ALTER TABLE crime_incidents DROP COLUMN is_alert_dispatched;
            DROP INDEX ix_node_aliases_node_pattern;
            CREATE UNIQUE INDEX ix_node_aliases_node_pattern ON node_aliases(node_pattern);
            CREATE INDEX ix_node_aliases_is_verified ON node_aliases(is_verified);
            CREATE INDEX ix_node_aliases_mapped_location_name ON node_aliases(mapped_location_name);
            """);

        DatabaseMigrator.Migrate(path);

        var schema = SchemaSnapshot.Read(path);
        Assert.True(SchemaSnapshot.IsCompatibleLegacyAlembicShape(LatestSchema(), schema),
            SchemaSnapshot.Diff(LatestSchema(), schema));
        Assert.Contains("index node_aliases(is_verified) unique=0 origin=c", schema);
        Assert.Contains("index node_aliases(mapped_location_name) unique=0 origin=c", schema);
        Assert.Equal("keep this legacy row", Scalar(path, "SELECT message FROM jms_crime_incidents WHERE id = 1"));
        Assert.Equal(0L, Scalar(path, "SELECT is_alert_dispatched FROM crime_incidents WHERE id = 'crime-1'"));
        Assert.Equal(0L, Scalar(path,
            "SELECT \"unique\" FROM pragma_index_list('node_aliases') WHERE name = 'ix_node_aliases_node_pattern'"));
    }

    [Fact]
    public void LegacyShapeRecognitionAllowsOnlyKnownMigrationDifferences()
    {
        var expected = SchemaSnapshot.AlembicBaseline();
        var actual = expected.ToList();
        foreach (var (key, value) in new (string Key, string Value)[]
        {
            ("articles.enrichment_attempts", "0"),
            ("articles.enrichment_status", "'enriched'"),
            ("crime_incidents.is_alert_dispatched", "0"),
            ("monitored_locations.district", "'Central'"),
            ("monitored_locations.under_maintenance", "0"),
            ("registration_invites.account_type", "'individual'"),
            ("registration_invites.email", "''"),
            ("registration_invites.email_normalized", "''"),
            ("shift_logs.is_deleted", "0"),
            ("solarwinds_alerts.is_dispatched", "0"),
            ("solarwinds_alerts.is_ticketed", "0"),
            ("system_config.alerted_eq_ids", "'[]'"),
            ("system_config.alerted_wildfire_ids", "'[]'"),
            ("system_config.baseline_override_cyber", "0.0"),
            ("system_config.baseline_override_phys", "0.0"),
            ("system_config.cyber_criticality_override", "0"),
            ("system_config.cyber_lethality_override", "0"),
            ("system_config.failed_login_alert_enabled", "FALSE"),
            ("system_config.failed_login_alert_recipients", "''"),
            ("system_config.failed_login_alert_threshold", "5"),
            ("system_config.failed_login_alert_window_minutes", "5"),
            ("system_config.global_risk_offset", "0"),
            ("system_config.internal_criticality_override", "0"),
            ("system_config.internal_lethality_override", "0"),
            ("system_config.internal_risk_offset", "0"),
            ("system_config.llm_context_window", "128000"),
            ("system_config.net_countermeasures", "3"),
            ("system_config.permission_catalog_version", "0"),
            ("system_config.physical_criticality_override", "0"),
            ("system_config.physical_lethality_override", "0"),
            ("system_config.public_app_url", "'http://localhost:8501'"),
            ("system_config.scheduler_applied_revision", "0"),
            ("system_config.scheduler_revision", "0"),
            ("system_config.scoring_mode", "'auto'"),
            ("system_config.sys_countermeasures", "3"),
            ("system_config.wildfire_proximity_state", "'{}'"),
            ("users.account_type", "'individual'"),
            ("users.default_shift", "'No Shift'"),
            ("users.is_active", "TRUE"),
            ("users.theme", "'standard'"),
        })
        {
            var index = actual.FindIndex(line => line.StartsWith($"column {key} ", StringComparison.Ordinal));
            Assert.NotEqual(-1, index);
            actual[index] = actual[index].Replace("default=null", $"default={value}", StringComparison.Ordinal);
            Assert.True(SchemaSnapshot.IsCompatibleLegacyAlembicShape(expected, actual), $"legacy default: {key}");
        }
        Assert.True(SchemaSnapshot.IsCompatibleLegacyAlembicShape(expected, actual), "known legacy server defaults");
        Replace(actual,
            "column monitored_locations.priority type=VARCHAR notnull=0 default=null pk=0",
            "column monitored_locations.priority type=INTEGER notnull=0 default=null pk=0");
        Assert.True(SchemaSnapshot.IsCompatibleLegacyAlembicShape(expected, actual), "legacy integer priority affinity");
        Replace(actual,
            "column users.created_at type=DATETIME notnull=1 default=null pk=0",
            "column users.created_at type=TIMESTAMP notnull=0 default=null pk=0");
        Replace(actual,
            "column users.email_verified_at type=DATETIME notnull=0 default=null pk=0",
            "column users.email_verified_at type=TIMESTAMP notnull=0 default=null pk=0");
        Replace(actual,
            "column users.last_activity_at type=DATETIME notnull=0 default=null pk=0",
            "column users.last_activity_at type=TIMESTAMP notnull=0 default=null pk=0");
        Replace(actual,
            "column users.last_login_at type=DATETIME notnull=0 default=null pk=0",
            "column users.last_login_at type=TIMESTAMP notnull=0 default=null pk=0");
        Assert.True(SchemaSnapshot.IsCompatibleLegacyAlembicShape(expected, actual), "legacy timestamp representations");
        Replace(actual,
            "index node_aliases(node_pattern) unique=0 origin=c",
            "index node_aliases(node_pattern) unique=1 origin=c");
        actual.Add("index node_aliases(is_verified) unique=0 origin=c");
        actual.Add("index node_aliases(mapped_location_name) unique=0 origin=c");

        Assert.True(SchemaSnapshot.IsCompatibleLegacyAlembicShape(expected, actual));

        var missingCrimeDispatch = actual.ToList();
        missingCrimeDispatch.Remove("column crime_incidents.is_alert_dispatched type=BOOLEAN notnull=0 default=0 pk=0");
        missingCrimeDispatch.Remove("index crime_incidents(is_alert_dispatched) unique=0 origin=c");
        Assert.True(SchemaSnapshot.IsCompatibleLegacyAlembicShape(expected, missingCrimeDispatch));

        var unknownIndex = actual.ToList();
        unknownIndex.Remove("index node_aliases(mapped_location_name) unique=0 origin=c");
        unknownIndex.Add("index node_aliases(custom) unique=0 origin=c");
        Assert.False(SchemaSnapshot.IsCompatibleLegacyAlembicShape(expected, unknownIndex));

        Replace(actual,
            "column keywords.weight type=INTEGER notnull=0 default=null pk=0",
            "column keywords.weight type=INTEGER notnull=0 default=1 pk=0");
        Assert.False(SchemaSnapshot.IsCompatibleLegacyAlembicShape(expected, actual));
    }

    [Fact]
    public void UnknownDatabaseIsRefused()
    {
        var path = NewPath();
        Execute(path, "CREATE TABLE something (id INTEGER)");
        Assert.Throws<InvalidOperationException>(() => DatabaseMigrator.Migrate(path));
    }

    [Fact]
    public void SeederCreatesDefaultsOnceAndKeepsOperatorEdits()
    {
        var path = NewPath();
        DatabaseMigrator.Migrate(path);
        var options = new SeedOptions("correct horse", "Admin@Example.com", DemoData: false);
        using (var context = NocIfcDbContext.Create(path))
        {
            DatabaseSeeder.Seed(context, options, NullLogger.Instance);
            var keyword = context.Keywords.Single(k => k.Word == "ransomware");
            keyword.Weight = 5;
            context.SaveChanges();
        }
        using (var context = NocIfcDbContext.Create(path))
        {
            DatabaseSeeder.Seed(context, options with { AdminPassword = "different" }, NullLogger.Instance);
        }

        using var check = NocIfcDbContext.Create(path);
        Assert.Equal(["admin", "analyst", "user-admin", "viewer"], check.Roles.Select(r => r.Name!).OrderBy(n => n).ToArray());
        var admin = check.Users.Single();
        Assert.True(BCrypt.Net.BCrypt.Verify("correct horse", admin.PasswordHash));
        Assert.Equal("admin@example.com", admin.EmailNormalized);
        Assert.NotNull(admin.EmailVerifiedAt);
        Assert.True(admin.IsActive);
        Assert.Equal(70, check.Keywords.Count());
        Assert.Equal(5, check.Keywords.Single(k => k.Word == "ransomware").Weight);
        Assert.Equal(7, check.FeedSources.Count());
        Assert.Equal(1, check.SystemConfigs.Single().PermissionCatalogVersion);
        Assert.Empty(check.HardwareAssets);
    }

    [Fact]
    public void DemoSeedAddsResourceAllocationDataOnlyToAnEmptyDatabase()
    {
        var path = NewPath();
        DatabaseMigrator.Migrate(path);
        for (var run = 0; run < 2; run++)
        {
            using var context = NocIfcDbContext.Create(path);
            DatabaseSeeder.Seed(context, new SeedOptions("pw", null, DemoData: true), NullLogger.Instance);
        }

        using (var check = NocIfcDbContext.Create(path))
        {
            Assert.Equal(14, check.MonitoredLocations.Count());
            Assert.Equal(11, check.MonitoredLocations.Count(site => site.LocType!.ToLower().Contains("fiber")));
            Assert.Equal(6, check.Personnel.Count());
            Assert.Equal(10, check.Equipment.Count());
            var orders = check.NetworkOrderCircuits.ToList().ToDictionary(row => row.CircuitNetworkOrderId,
                row => System.Text.Json.JsonSerializer.Deserialize<string[]>(row.AssociatedCircuitNetworkOrderIds)!);
            Assert.Equal(10, orders.Count);
            Assert.All(orders, pair => Assert.All(pair.Value, other => Assert.Contains(pair.Key, orders[other])));
            Assert.Equal(["CAMPUS", "OFFSITE", "SITE", "TECH"], check.Equipment.Select(item => item.LocationKind).Distinct().OrderBy(kind => kind).ToArray());
            Assert.Empty(check.SolarwindsAlerts);
        }

        // A database that already has sites never gets demo resources.
        var existing = NewPath();
        DatabaseMigrator.Migrate(existing);
        Execute(existing, "INSERT INTO monitored_locations (name, lat, lon) VALUES ('Real Site', 34, -92)");
        using (var context = NocIfcDbContext.Create(existing))
        {
            DatabaseSeeder.Seed(context, new SeedOptions("pw", null, DemoData: true), NullLogger.Instance);
        }
        using var untouched = NocIfcDbContext.Create(existing);
        Assert.Equal(["Real Site"], untouched.MonitoredLocations.Select(site => site.Name!).ToArray());
        Assert.Empty(untouched.Personnel);
        Assert.Empty(untouched.Equipment);
    }

    [Fact]
    public void DemoSeedAddsSevenDaysOfHourlyMetricHistoryOnlyWhenEmpty()
    {
        var path = NewPath();
        DatabaseMigrator.Migrate(path);
        var before = DateTime.UtcNow;
        for (var run = 0; run < 2; run++)
        {
            using var context = NocIfcDbContext.Create(path);
            DatabaseSeeder.Seed(context, new SeedOptions("pw", null, DemoData: true), NullLogger.Instance);
        }
        var after = DateTime.UtcNow;

        using (var check = NocIfcDbContext.Create(path))
        {
            var hours = check.DashboardMetricHistory.OrderBy(row => row.RecordedHour).Select(row => row.RecordedHour).ToArray();
            Assert.Equal(168, hours.Length);
            // Ends at the last full hour, one row per hour with no gaps.
            Assert.InRange(hours[^1], TruncateToHour(before).AddHours(-1), TruncateToHour(after).AddHours(-1));
            Assert.All(hours.Zip(hours.Skip(1)), pair => Assert.Equal(TimeSpan.FromHours(1), pair.Second - pair.First));
            Assert.All(check.DashboardMetricHistory, row => Assert.True(row.RssCount >= 0 && row.CveCount >= 0 && row.HazardCount >= 0 && row.CloudCount >= 0));
        }

        // Real history is never padded with demo rows.
        var existing = NewPath();
        DatabaseMigrator.Migrate(existing);
        Execute(existing, "INSERT INTO dashboard_metric_history (recorded_hour, rss_count) VALUES ('2026-12-01 10:00:00.000000', 3)");
        using (var context = NocIfcDbContext.Create(existing))
        {
            DatabaseSeeder.Seed(context, new SeedOptions("pw", null, DemoData: true), NullLogger.Instance);
        }
        using var untouched = NocIfcDbContext.Create(existing);
        Assert.Equal(1, untouched.DashboardMetricHistory.Count());

        static DateTime TruncateToHour(DateTime value) => new(value.Year, value.Month, value.Day, value.Hour, 0, 0, value.Kind);
    }

    [Fact]
    public void SeederVerifiesEmailLessBootstrapAdminAndResolvesPendingRequests()
    {
        var path = NewPath();
        DatabaseMigrator.Migrate(path);
        using (var context = NocIfcDbContext.Create(path))
        {
            DatabaseSeeder.Seed(context, new SeedOptions("pw", null, false), NullLogger.Instance);
            var admin = context.Users.Single();
            context.EmailChangeRequests.AddRange(
                new EmailChangeRequest { UserId = admin.Id, RequestedEmail = "noc@example.com", RequestedEmailNormalized = "noc@example.com", Status = "pending_review", RequestedAt = DateTime.UtcNow },
                new EmailChangeRequest { UserId = admin.Id, RequestedEmail = "old@example.com", RequestedEmailNormalized = "old@example.com", Status = "pending_verification", RequestedAt = DateTime.UtcNow });
            context.SaveChanges();
        }
        using (var context = NocIfcDbContext.Create(path))
        {
            DatabaseSeeder.Seed(context, new SeedOptions("pw", "NOC@example.com", false), NullLogger.Instance);
        }

        using var check = NocIfcDbContext.Create(path);
        Assert.Equal("noc@example.com", check.Users.Single().EmailNormalized);
        Assert.Equal("completed", check.EmailChangeRequests.Single(r => r.RequestedEmail == "noc@example.com").Status);
        Assert.Equal("denied", check.EmailChangeRequests.Single(r => r.RequestedEmail == "old@example.com").Status);
        Assert.Equal("bootstrap_recovery_email_configured", check.AccountAuditEvents.Single().EventType);
    }

    [Fact]
    public void SplitPersonnelContactMovesEmailsAndPhones()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261204205248_ResourcePermanentInstallAndHomeBase");
        }
        Execute(path, """
            INSERT INTO personnel (name, contact, status, site_kind, created_at, updated_at) VALUES
                ('Mail', ' pat@example.com ', 'AVAILABLE', 'CAMPUS', '2026-12-01', '2026-12-01'),
                ('Phone', '501-555-0101', 'AVAILABLE', 'CAMPUS', '2026-12-01', '2026-12-01');
            """);
        DatabaseMigrator.Migrate(path);
        Assert.Equal("pat@example.com|", Scalar(path, "SELECT coalesce(email, '') || '|' || coalesce(phone, '') FROM personnel WHERE name = 'Mail'"));
        Assert.Equal("|501-555-0101", Scalar(path, "SELECT coalesce(email, '') || '|' || coalesce(phone, '') FROM personnel WHERE name = 'Phone'"));
    }

    [Fact]
    public void RenameResourceManagementGrantKeepsRolePageAccess()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261206213407_SplitPersonnelContact");
        }
        Execute(path, """
            INSERT INTO roles (name, allowed_pages) VALUES
                ('ops', '["Global Dashboards","Resource Management","Shift Logbook"]'),
                ('both', '["Resource Allocation","Resource Management"]'),
                ('none', '["Regional Grid","Threat Hunting \u0026 IOCs"]'),
                ('empty', NULL);
            """);
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261207175558_RenameResourceManagementGrant");
        }
        Assert.Equal("""["Global Dashboards","Resource Allocation","Shift Logbook"]""", Scalar(path, "SELECT allowed_pages FROM roles WHERE name = 'ops'"));
        Assert.Equal("""["Resource Allocation"]""", Scalar(path, "SELECT allowed_pages FROM roles WHERE name = 'both'"));
        Assert.Equal("""["Regional Grid","Threat Hunting \u0026 IOCs"]""", Scalar(path, "SELECT allowed_pages FROM roles WHERE name = 'none'"));
        Assert.Equal(DBNull.Value, Scalar(path, "SELECT allowed_pages FROM roles WHERE name = 'empty'"));
    }

    [Fact]
    public void RemoveEquipmentNotReadyConvertsByLocation()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261207185107_AddResourceSiteStatus");
        }
        Execute(path, """
            INSERT INTO monitored_locations (id, name, lat, lon) VALUES (1, 'Hut', 34, -92);
            INSERT INTO personnel (id, name, phone, status, site_kind, created_at, updated_at) VALUES (1, 'Pat', '501-555-0101', 'AVAILABLE', 'CAMPUS', '2026-12-01', '2026-12-01');
            INSERT INTO equipment (name, category, status, status_description, location_kind, site_id, tech_id, offsite_custodian, is_permanent, created_at, updated_at) VALUES
                ('campus', 'MOBILE_GENERATOR', 'NOT_READY', 'x', 'CAMPUS', NULL, NULL, NULL, 0, '2026-12-01', '2026-12-01'),
                ('offsite', 'MOBILE_GENERATOR', 'NOT_READY', 'x', 'OFFSITE', NULL, NULL, 'Vendor', 0, '2026-12-01', '2026-12-01'),
                ('site', 'MOBILE_GENERATOR', 'NOT_READY', 'x', 'SITE', 1, NULL, NULL, 0, '2026-12-01', '2026-12-01'),
                ('installed', 'STATIC_GENERATOR', 'NOT_READY', 'x', 'SITE', 1, NULL, NULL, 1, '2026-12-01', '2026-12-01'),
                ('tech', 'MOBILE_GENERATOR', 'NOT_READY', 'x', 'TECH', NULL, 1, NULL, 0, '2026-12-01', '2026-12-01'),
                ('ready', 'MOBILE_GENERATOR', 'READY', 'x', 'CAMPUS', NULL, NULL, NULL, 0, '2026-12-01', '2026-12-01');
            """);
        DatabaseMigrator.Migrate(path);
        Assert.Equal("campus:MAINTENANCE,installed:MAINTENANCE,offsite:MAINTENANCE,ready:READY,site:DEPLOYED,tech:DEPLOYED",
            Scalar(path, "SELECT group_concat(name || ':' || status, ',') FROM (SELECT name, status FROM equipment ORDER BY name)"));
        Assert.Throws<SqliteException>(() => Execute(path, "UPDATE equipment SET status = 'NOT_READY' WHERE name = 'ready'"));
    }

    [Fact]
    public void ReplacePersonnelStatusesMigratesRowsAndPreservesEquipmentLinks()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261207220011_AddEquipmentFailedUnavailable");
        }
        Execute(path, """
            INSERT INTO monitored_locations (id, name, lat, lon) VALUES (1, 'Hut', 34, -92);
            INSERT INTO personnel (id, name, email, status, site_kind, site_id, created_at, updated_at) VALUES
                (1, 'On site', 'onsite@example.com', 'ON_SITE', 'SITE', 1, '2026-12-01', '2026-12-01'),
                (2, 'Returning', 'returning@example.com', 'RETURNING', 'SITE', 1, '2026-12-01', '2026-12-01');
            INSERT INTO equipment (name, category, status, status_description, location_kind, tech_id, created_at, updated_at)
                VALUES ('Radio', 'MOBILE_GENERATOR', 'DEPLOYED', 'With tech', 'TECH', 1, '2026-12-01', '2026-12-01');
            """);

        DatabaseMigrator.Migrate(path);

        Assert.Equal("COMMITTED", Scalar(path, "SELECT status FROM personnel WHERE id = 1"));
        Assert.Equal("AVAILABLE", Scalar(path, "SELECT status FROM personnel WHERE id = 2"));
        Assert.Equal("SITE|1", Scalar(path, "SELECT site_kind || '|' || site_id FROM personnel WHERE id = 2"));
        Assert.Equal(1L, Scalar(path, "SELECT count(*) FROM equipment WHERE tech_id = 1"));
        Assert.Throws<SqliteException>(() => Execute(path, "UPDATE personnel SET status = 'ON_SITE' WHERE id = 1"));
        Assert.Throws<SqliteException>(() => Execute(path, "UPDATE personnel SET status = 'RETURNING' WHERE id = 2"));
    }

    [Fact]
    public void AddResourceSiteStatusNoteKeepsOperatorStatusesAndDropsDerivedOnes()
    {
        var path = NewPath();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.GetService<IMigrator>().Migrate("20261215213219_AddFiberIncidentArtifacts");
        }
        Execute(path, """
            INSERT INTO monitored_locations (id, name, lat, lon, loc_type) VALUES (1, 'Hut A', 34, -92, 'Fiber Hut'), (2, 'Hut B', 34, -92, 'Fiber Hut');
            INSERT INTO resource_site_statuses (site_id, status, updated_at, updated_by) VALUES
                (1, 'DOWN', '2026-12-01', 'operator'),
                (2, 'DEGRADED', '2026-12-01', NULL);
            """);

        DatabaseMigrator.Migrate(path);

        // A row with no operator was written by the old equipment recompute; status is now derived on read instead.
        Assert.Equal("1|DOWN|operator|", Scalar(path, "SELECT group_concat(site_id || '|' || status || '|' || updated_by || '|' || COALESCE(note, '')) FROM resource_site_statuses"));
    }

    // A database shaped like one Alembic left at 20261125_0025: the baseline schema plus
    // alembic_version, without EF history.
    private string AlembicDatabase()
    {
        var path = NewPath();
        TestDatabases.CreateBaseline(path);
        Execute(path, "DROP TABLE __EFMigrationsHistory; DROP TABLE IF EXISTS __EFMigrationsLock; "
                      + "CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL, CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)); "
                      + $"INSERT INTO alembic_version VALUES ('{DatabaseMigrator.AdoptedAlembicRevision}');");
        return path;
    }

    private string NewPath() => Path.Combine(_directory, $"{Guid.NewGuid():N}.db");

    private static void Execute(string path, string sql)
    {
        using var connection = new SqliteConnection($"Data Source={path};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static void ExecuteWithForeignKeys(string path, string sql)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            ForeignKeys = true,
            Pooling = false,
        }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static void Replace(List<string> lines, string oldLine, string newLine)
    {
        var index = lines.IndexOf(oldLine);
        Assert.NotEqual(-1, index);
        lines[index] = newLine;
    }

    private static object? Scalar(string path, string sql)
    {
        using var connection = new SqliteConnection($"Data Source={path};Mode=ReadOnly;Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }
}
