namespace NocIfc.Infrastructure.Persistence.EntityFramework;

// Frozen conversion from pre-RBAC grant strings to permission IDs, used by the
// ConvertToRoleBasedAccess migration and its preflight. Never edit after that migration ships:
// later catalog changes need their own migration. One legacy key may map to several IDs
// (the Operational Email page also granted sending and scheduling before the split).
public static class RbacLegacyPermissionMap
{
    public static readonly IReadOnlyList<(string LegacyKey, string PermissionId)> Rows =
    [
        ("Global Dashboards", "page.dashboards"),
        ("Threat Telemetry", "page.threat-telemetry"),
        ("Regional Grid", "page.regional-grid"),
        ("Threat Hunting & IOCs", "page.threat-hunting"),
        ("AIOps RCA", "page.aiops-rca"),
        ("Shift Logbook", "page.shift-logbook"),
        ("Reporting & Briefings", "page.reporting"),
        ("Operational Email", "page.operational-email"),
        ("Operational Email", "email.operational.send"),
        ("Operational Email", "email.operational.schedule"),
        ("Resource Allocation", "page.resources"),
        ("Resource Management", "page.resources"),
        ("Settings & Admin", "page.admin"),
        ("Keyword Analysis", "page.keyword-analysis"),
        ("Action: Pin Articles", "threat.articles.pin"),
        ("Action: Boost Threat Score", "threat.articles.boost"),
        ("Action: Manually Sync Data", "data.sync"),
        ("Action: Generate Reports", "reports.generate"),
        ("Action: Generate Risk Snapshot", "risk.snapshot.generate"),
        ("Action: Run RCA Analysis", "aiops.rca.run"),
        ("Action: Clear AIOps Data", "aiops.data.clear"),
        ("Action: Dispatch Exec Report", "reports.dispatch"),
        ("Action: Send Email", "email.send"),
        ("Action: Submit Shift Log", "logbook.entries.submit"),
        ("Action: Manage Shift Logs", "logbook.entries.manage"),
        ("Action: Dispatch RCA Tickets", "aiops.tickets.dispatch"),
        ("Action: Acknowledge RCA Alerts", "aiops.alerts.acknowledge"),
        ("Action: Manage Site Maintenance", "aiops.maintenance.manage"),
        ("Action: Allocate Resources", "resources.allocate"),
        ("Action: Manage Resources", "resources.manage"),
        ("Action: Adjust Risk Scoring Overrides", "risk.scoring.manage"),
        ("Action: Manage Scheduler Settings", "settings.scheduler.manage"),
        ("Action: Manage Application Settings", "settings.application.manage"),
        ("Action: Manage Users", "identity.users.manage"),
        ("Action: Manage Roles", "identity.roles.manage"),
        ("Action: Review Account Recovery Requests", "identity.recovery.review"),
        ("Action: Approve Recovery Email Changes", "identity.recovery-email.approve"),
        ("Action: Trigger AI Functions", "ai.functions.trigger"),
        ("Tab: Dashboards -> Operational", "tab.dashboards.operational"),
        ("Tab: Dashboards -> Global Risk", "tab.dashboards.global-risk"),
        ("Tab: Dashboards -> Internal Risk", "tab.dashboards.internal-risk"),
        ("Tab: Dashboards -> Unified Brief", "tab.dashboards.unified-brief"),
        ("Tab: Threat Telemetry -> RSS Triage", "tab.threat-telemetry.rss"),
        ("Tab: Threat Telemetry -> CISA KEV", "tab.threat-telemetry.cisa-kev"),
        ("Tab: Threat Telemetry -> Cloud Services", "tab.threat-telemetry.cloud"),
        ("Tab: Threat Telemetry -> Perimeter Crime", "tab.threat-telemetry.crime"),
        ("Tab: Regional Grid -> Geospatial Map", "tab.regional-grid.geospatial"),
        ("Tab: Regional Grid -> Executive Dash", "tab.regional-grid.executive"),
        ("Tab: Regional Grid -> Hazard Analytics", "tab.regional-grid.hazard"),
        ("Tab: Regional Grid -> Location Matrix", "tab.regional-grid.matrix"),
        ("Tab: Regional Grid -> Weather Alerts Log", "tab.regional-grid.alerts"),
        ("Tab: Regional Grid -> Atmos Weather", "tab.regional-grid.atmos"),
        ("Tab: Threat Hunting -> Global IOC Matrix", "tab.threat-hunting.ioc"),
        ("Tab: Threat Hunting -> Deep Hunt Builder", "tab.threat-hunting.hunt"),
        ("Tab: Reporting -> Elastic SIEM Report", "tab.threat-hunting.siem"),
        ("Tab: AIOps RCA -> Active Board", "tab.aiops-rca.board"),
        ("Tab: AIOps RCA -> Predictive Analytics", "tab.aiops-rca.predictive"),
        ("Tab: AIOps RCA -> Global Correlation", "tab.aiops-rca.correlation"),
        ("Tab: Shift Log -> Active Shift", "tab.shift-logbook.active"),
        ("Tab: Shift Log -> History", "tab.shift-logbook.history"),
        ("Tab: Reporting -> Daily Fusion", "tab.reporting.daily-fusion"),
        ("Tab: Reporting -> Report Builder", "tab.reporting.builder"),
        ("Tab: Reporting -> Shared Library", "tab.reporting.library"),
        ("Tab: Settings -> Facility Locations", "tab.admin.facilities"),
        ("Tab: Settings -> Email Contacts", "tab.admin.email-contacts"),
        ("Tab: Settings -> Network Orders & Circuits", "tab.admin.network-orders"),
        ("Tab: Settings -> Internal Assets", "tab.admin.assets"),
        ("Tab: Settings -> RSS Sources", "tab.admin.rss"),
        ("Tab: Settings -> AI & SMTP", "tab.admin.ai-smtp"),
        ("Tab: Settings -> Application Settings", "tab.admin.application"),
        ("Tab: Settings -> Users & Roles", "tab.admin.users"),
        ("Tab: Settings -> Audit Log", "tab.admin.audit-log"),
        ("Tab: Settings -> Backup & Restore", "tab.admin.backup"),
        ("Tab: Settings -> Danger Zone", "tab.admin.danger"),
    ];

    // Stored strings that grant nothing today (removed from the catalog before this conversion).
    // Conversion drops them with a logged count instead of aborting. Extend from the operator's
    // production stored-string inventory before cutover if it shows other inert strings.
    public static readonly IReadOnlyList<string> RetiredLegacyKeys =
    [
        "Action: Train ML Model",
        "Tab: Settings -> ML Training",
    ];

    // Role names that carried full administrative access by name before the conversion.
    public static readonly IReadOnlyList<string> AdministratorRoleNames = ["admin", "administrator"];

    public static string ToSqlValues() =>
        string.Join(",\n", Rows.Select(row => $"('{Escape(row.LegacyKey)}', '{Escape(row.PermissionId)}')"));

    public static string ToSqlList(IEnumerable<string> values) =>
        string.Join(", ", values.Select(value => $"'{Escape(value)}'"));

    private static string Escape(string value) => value.Replace("'", "''", StringComparison.Ordinal);
}
