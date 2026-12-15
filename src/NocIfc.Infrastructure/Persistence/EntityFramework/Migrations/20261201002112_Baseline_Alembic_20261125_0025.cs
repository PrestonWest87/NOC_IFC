using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NocIfc.Infrastructure.Persistence.EntityFramework.Migrations
{
    // Recreates the Alembic 20261125_0025 schema for new databases. Existing Alembic databases are
    // adopted instead (DatabaseMigrator records this migration as applied without running it), so
    // this file must keep producing exactly alembic_20261125_0025.schema; a test enforces that.
    // Hand edit: the generated `.Annotation("Sqlite:Autoincrement", true)` calls were removed, because
    // Alembic integer keys are rowid aliases without AUTOINCREMENT. Never regenerate this migration.
    public partial class Baseline_Alembic_20261125_0025 : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "articles",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    title = table.Column<string>(type: "VARCHAR", nullable: true),
                    link = table.Column<string>(type: "VARCHAR", nullable: true),
                    summary = table.Column<string>(type: "TEXT", nullable: true),
                    published_date = table.Column<string>(type: "DATETIME", nullable: true),
                    source = table.Column<string>(type: "VARCHAR", nullable: true),
                    score = table.Column<double>(type: "FLOAT", nullable: true),
                    category = table.Column<string>(type: "VARCHAR", nullable: true),
                    keywords_found = table.Column<string>(type: "JSON", nullable: true),
                    is_bubbled = table.Column<bool>(type: "BOOLEAN", nullable: true),
                    story_group = table.Column<string>(type: "VARCHAR", nullable: true),
                    human_feedback = table.Column<int>(type: "INTEGER", nullable: true),
                    full_content = table.Column<string>(type: "TEXT", nullable: true),
                    ai_bluf = table.Column<string>(type: "TEXT", nullable: true),
                    is_pinned = table.Column<bool>(type: "BOOLEAN", nullable: true),
                    ingested_at = table.Column<string>(type: "DATETIME", nullable: true),
                    enrichment_status = table.Column<string>(type: "VARCHAR", nullable: true),
                    enrichment_attempts = table.Column<int>(type: "INTEGER", nullable: true),
                    last_enrichment_error = table.Column<string>(type: "TEXT", nullable: true),
                    last_enriched_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_articles", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "bgp_anomalies",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    asn = table.Column<string>(type: "VARCHAR", nullable: true),
                    event_type = table.Column<string>(type: "VARCHAR", nullable: true),
                    description = table.Column<string>(type: "TEXT", nullable: true),
                    detected_at = table.Column<string>(type: "DATETIME", nullable: true),
                    is_resolved = table.Column<bool>(type: "BOOLEAN", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_bgp_anomalies", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "cloud_outages",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    provider = table.Column<string>(type: "VARCHAR", nullable: true),
                    service = table.Column<string>(type: "VARCHAR", nullable: true),
                    title = table.Column<string>(type: "VARCHAR", nullable: true),
                    description = table.Column<string>(type: "TEXT", nullable: true),
                    link = table.Column<string>(type: "VARCHAR", nullable: true),
                    is_resolved = table.Column<bool>(type: "BOOLEAN", nullable: true),
                    updated_at = table.Column<string>(type: "DATETIME", nullable: true),
                    external_id = table.Column<string>(type: "VARCHAR(255)", nullable: true),
                    status_code = table.Column<string>(type: "VARCHAR(64)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_cloud_outages", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "crime_incidents",
                columns: table => new
                {
                    id = table.Column<string>(type: "VARCHAR", nullable: false),
                    category = table.Column<string>(type: "VARCHAR", nullable: true),
                    raw_title = table.Column<string>(type: "VARCHAR", nullable: true),
                    timestamp = table.Column<string>(type: "DATETIME", nullable: true),
                    distance_miles = table.Column<double>(type: "FLOAT", nullable: true),
                    severity = table.Column<string>(type: "VARCHAR", nullable: true),
                    lat = table.Column<double>(type: "FLOAT", nullable: true),
                    lon = table.Column<double>(type: "FLOAT", nullable: true),
                    is_alert_dispatched = table.Column<bool>(type: "BOOLEAN", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_crime_incidents", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "cve_items",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    cve_id = table.Column<string>(type: "VARCHAR", nullable: true),
                    vendor = table.Column<string>(type: "VARCHAR", nullable: true),
                    product = table.Column<string>(type: "VARCHAR", nullable: true),
                    vulnerability_name = table.Column<string>(type: "VARCHAR", nullable: true),
                    date_added = table.Column<string>(type: "DATETIME", nullable: true),
                    description = table.Column<string>(type: "TEXT", nullable: true),
                    required_action = table.Column<string>(type: "TEXT", nullable: true),
                    due_date = table.Column<DateOnly>(type: "VARCHAR", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_cve_items", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "daily_briefings",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    report_date = table.Column<string>(type: "DATETIME", nullable: true),
                    content = table.Column<string>(type: "TEXT", nullable: true),
                    created_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_daily_briefings", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "daily_threat_scores",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    record_date = table.Column<string>(type: "DATETIME", nullable: true),
                    cyber_points = table.Column<double>(type: "FLOAT", nullable: true),
                    physical_points = table.Column<double>(type: "FLOAT", nullable: true),
                    cyber_baseline = table.Column<double>(type: "FLOAT", nullable: true),
                    physical_baseline = table.Column<double>(type: "FLOAT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_daily_threat_scores", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "elastic_events",
                columns: table => new
                {
                    id = table.Column<string>(type: "VARCHAR", nullable: false),
                    timestamp = table.Column<string>(type: "DATETIME", nullable: true),
                    index_name = table.Column<string>(type: "VARCHAR", nullable: true),
                    severity = table.Column<string>(type: "VARCHAR", nullable: true),
                    message = table.Column<string>(type: "VARCHAR", nullable: true),
                    source_ip = table.Column<string>(type: "VARCHAR", nullable: true),
                    event_category = table.Column<string>(type: "VARCHAR", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_elastic_events", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "extracted_iocs",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    article_id = table.Column<int>(type: "INTEGER", nullable: true),
                    indicator_type = table.Column<string>(type: "VARCHAR", nullable: true),
                    indicator_value = table.Column<string>(type: "VARCHAR", nullable: true),
                    context = table.Column<string>(type: "TEXT", nullable: true),
                    detected_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_extracted_iocs", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "failed_login_attempts",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    username = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    source_ip = table.Column<string>(type: "VARCHAR(64)", nullable: true),
                    attempted_at = table.Column<string>(type: "DATETIME", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_failed_login_attempts", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "feed_sources",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    url = table.Column<string>(type: "VARCHAR", nullable: true),
                    name = table.Column<string>(type: "VARCHAR", nullable: true),
                    is_active = table.Column<bool>(type: "BOOLEAN", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_feed_sources", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "fiber_email_contacts",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    name = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    company = table.Column<string>(type: "VARCHAR(200)", nullable: false),
                    email = table.Column<string>(type: "VARCHAR(254)", nullable: false),
                    phone = table.Column<string>(type: "VARCHAR(64)", nullable: true),
                    sort_order = table.Column<int>(type: "INTEGER", nullable: false, defaultValueSql: "0")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_fiber_email_contacts", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "geojson_cache",
                columns: table => new
                {
                    feed_name = table.Column<string>(type: "VARCHAR", nullable: false),
                    data = table.Column<string>(type: "JSON", nullable: true),
                    updated_at = table.Column<string>(type: "DATETIME", nullable: true),
                    last_attempt_at = table.Column<string>(type: "DATETIME", nullable: true),
                    last_success_at = table.Column<string>(type: "DATETIME", nullable: true),
                    last_error = table.Column<string>(type: "TEXT", nullable: true),
                    last_http_status = table.Column<int>(type: "INTEGER", nullable: true),
                    last_duration_ms = table.Column<int>(type: "INTEGER", nullable: true),
                    retry_after_at = table.Column<string>(type: "DATETIME", nullable: true),
                    etag = table.Column<string>(type: "VARCHAR(512)", nullable: true),
                    last_modified = table.Column<string>(type: "VARCHAR(128)", nullable: true),
                    feature_count = table.Column<int>(type: "INTEGER", nullable: true),
                    coverage_summary = table.Column<string>(type: "JSON", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_geojson_cache", x => x.feed_name);
                });

            migrationBuilder.CreateTable(
                name: "hardware_assets",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    ip_address = table.Column<string>(type: "VARCHAR", nullable: false),
                    asset_name = table.Column<string>(type: "VARCHAR", nullable: true),
                    host_type = table.Column<string>(type: "VARCHAR", nullable: true),
                    ip_addresses = table.Column<string>(type: "TEXT", nullable: true),
                    operating_system = table.Column<string>(type: "VARCHAR", nullable: true),
                    os_architecture = table.Column<string>(type: "VARCHAR", nullable: true),
                    os_family = table.Column<string>(type: "VARCHAR", nullable: true),
                    os_product = table.Column<string>(type: "VARCHAR", nullable: true),
                    os_vendor = table.Column<string>(type: "VARCHAR", nullable: true),
                    os_version = table.Column<string>(type: "VARCHAR", nullable: true),
                    instances = table.Column<int>(type: "INTEGER", nullable: true),
                    critical_instances = table.Column<int>(type: "INTEGER", nullable: true),
                    severe_instances = table.Column<int>(type: "INTEGER", nullable: true),
                    moderate_instances = table.Column<int>(type: "INTEGER", nullable: true),
                    vulnerabilities = table.Column<int>(type: "INTEGER", nullable: true),
                    critical_vulnerabilities = table.Column<int>(type: "INTEGER", nullable: true),
                    severe_vulnerabilities = table.Column<int>(type: "INTEGER", nullable: true),
                    moderate_vulnerabilities = table.Column<int>(type: "INTEGER", nullable: true),
                    exploit_count = table.Column<int>(type: "INTEGER", nullable: true),
                    malware_count = table.Column<int>(type: "INTEGER", nullable: true),
                    raw_risk_score = table.Column<double>(type: "FLOAT", nullable: true),
                    risk_score = table.Column<double>(type: "FLOAT", nullable: true),
                    last_updated = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_hardware_assets", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "internal_risk_snapshots",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    timestamp = table.Column<string>(type: "DATETIME", nullable: true),
                    score = table.Column<double>(type: "FLOAT", nullable: true),
                    risk_level = table.Column<string>(type: "VARCHAR", nullable: true),
                    total_assets = table.Column<int>(type: "INTEGER", nullable: true),
                    total_osint_hits = table.Column<int>(type: "INTEGER", nullable: true),
                    critical_osint_hits = table.Column<int>(type: "INTEGER", nullable: true),
                    hw_data_json = table.Column<string>(type: "TEXT", nullable: true),
                    sw_data_json = table.Column<string>(type: "TEXT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_internal_risk_snapshots", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "keywords",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    word = table.Column<string>(type: "VARCHAR", nullable: true),
                    weight = table.Column<int>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_keywords", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "microsoft_365_status_state",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    last_attempt_at = table.Column<string>(type: "DATETIME", nullable: true),
                    last_success_at = table.Column<string>(type: "DATETIME", nullable: true),
                    last_duration_ms = table.Column<int>(type: "INTEGER", nullable: true),
                    last_http_status = table.Column<int>(type: "INTEGER", nullable: true),
                    last_error = table.Column<string>(type: "VARCHAR(500)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_microsoft_365_status_state", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "monitored_locations",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    name = table.Column<string>(type: "VARCHAR", nullable: true),
                    lat = table.Column<double>(type: "FLOAT", nullable: true),
                    lon = table.Column<double>(type: "FLOAT", nullable: true),
                    loc_type = table.Column<string>(type: "VARCHAR", nullable: true),
                    district = table.Column<string>(type: "VARCHAR", nullable: true),
                    priority = table.Column<string>(type: "VARCHAR", nullable: true),
                    current_spc_risk = table.Column<string>(type: "VARCHAR", nullable: true),
                    last_updated = table.Column<string>(type: "DATETIME", nullable: true),
                    under_maintenance = table.Column<bool>(type: "BOOLEAN", nullable: true),
                    maintenance_etr = table.Column<string>(type: "DATETIME", nullable: true),
                    maintenance_reason = table.Column<string>(type: "TEXT", nullable: true),
                    last_auto_ticket = table.Column<string>(type: "DATETIME", nullable: true),
                    last_escalation_ticket = table.Column<string>(type: "DATETIME", nullable: true),
                    last_auto_dispatch = table.Column<string>(type: "DATETIME", nullable: true),
                    last_escalation_dispatch = table.Column<string>(type: "DATETIME", nullable: true),
                    status_modified_by = table.Column<string>(type: "VARCHAR", nullable: true),
                    status_modified_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_monitored_locations", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "network_order_circuits",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    a_location = table.Column<string>(type: "VARCHAR(250)", nullable: false),
                    z_location = table.Column<string>(type: "VARCHAR(250)", nullable: false),
                    circuit_network_order_id = table.Column<string>(type: "VARCHAR(200)", nullable: false),
                    company = table.Column<string>(type: "VARCHAR(200)", nullable: false),
                    sort_order = table.Column<int>(type: "INTEGER", nullable: false, defaultValueSql: "0"),
                    associated_circuit_network_order_ids = table.Column<string>(type: "JSON", nullable: false, defaultValue: "[]")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_network_order_circuits", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "node_aliases",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    node_pattern = table.Column<string>(type: "VARCHAR", nullable: true),
                    mapped_location_name = table.Column<string>(type: "VARCHAR", nullable: true),
                    confidence_score = table.Column<double>(type: "FLOAT", nullable: true),
                    is_verified = table.Column<bool>(type: "BOOLEAN", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_node_aliases", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "onpage_email_contacts",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    department = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    email = table.Column<string>(type: "VARCHAR(254)", nullable: false),
                    sort_order = table.Column<int>(type: "INTEGER", nullable: false, defaultValueSql: "0")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_onpage_email_contacts", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "regional_hazards",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    hazard_id = table.Column<string>(type: "VARCHAR", nullable: true),
                    hazard_type = table.Column<string>(type: "VARCHAR", nullable: true),
                    severity = table.Column<string>(type: "VARCHAR", nullable: true),
                    title = table.Column<string>(type: "VARCHAR", nullable: true),
                    description = table.Column<string>(type: "TEXT", nullable: true),
                    location = table.Column<string>(type: "VARCHAR", nullable: true),
                    updated_at = table.Column<string>(type: "DATETIME", nullable: true),
                    last_seen_at = table.Column<string>(type: "DATETIME", nullable: true),
                    status = table.Column<string>(type: "VARCHAR(24)", nullable: false, defaultValue: "unknown"),
                    sent_at = table.Column<string>(type: "DATETIME", nullable: true),
                    effective_at = table.Column<string>(type: "DATETIME", nullable: true),
                    onset_at = table.Column<string>(type: "DATETIME", nullable: true),
                    expires_at = table.Column<string>(type: "DATETIME", nullable: true),
                    event_ending_at = table.Column<string>(type: "DATETIME", nullable: true),
                    message_type = table.Column<string>(type: "VARCHAR(16)", nullable: true),
                    references_json = table.Column<string>(type: "JSON", nullable: true),
                    coverage_scope = table.Column<string>(type: "VARCHAR(24)", nullable: true),
                    coverage_precision = table.Column<string>(type: "VARCHAR(32)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_regional_hazards", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "regional_outages",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    outage_type = table.Column<string>(type: "VARCHAR", nullable: true),
                    provider = table.Column<string>(type: "VARCHAR", nullable: true),
                    description = table.Column<string>(type: "TEXT", nullable: true),
                    affected_area = table.Column<string>(type: "VARCHAR", nullable: true),
                    lat = table.Column<double>(type: "FLOAT", nullable: true),
                    lon = table.Column<double>(type: "FLOAT", nullable: true),
                    radius_km = table.Column<double>(type: "FLOAT", nullable: true),
                    detected_at = table.Column<string>(type: "DATETIME", nullable: true),
                    is_resolved = table.Column<bool>(type: "BOOLEAN", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_regional_outages", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "registration_invites",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    username = table.Column<string>(type: "VARCHAR", nullable: false),
                    role = table.Column<string>(type: "VARCHAR", nullable: false),
                    token_hash = table.Column<string>(type: "VARCHAR", nullable: false),
                    created_by = table.Column<string>(type: "VARCHAR", nullable: false),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false),
                    expires_at = table.Column<string>(type: "DATETIME", nullable: false),
                    used_at = table.Column<string>(type: "DATETIME", nullable: true),
                    email = table.Column<string>(type: "VARCHAR(254)", nullable: false),
                    email_normalized = table.Column<string>(type: "VARCHAR(254)", nullable: false),
                    account_type = table.Column<string>(type: "VARCHAR(20)", nullable: false),
                    revoked_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_registration_invites", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "roles",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    name = table.Column<string>(type: "VARCHAR", nullable: true),
                    allowed_pages = table.Column<string>(type: "JSON", nullable: true),
                    allowed_actions = table.Column<string>(type: "JSON", nullable: true),
                    allowed_site_types = table.Column<string>(type: "JSON", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_roles", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "saved_reports",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    title = table.Column<string>(type: "VARCHAR", nullable: true),
                    author = table.Column<string>(type: "VARCHAR", nullable: true),
                    content = table.Column<string>(type: "TEXT", nullable: true),
                    created_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_saved_reports", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "scheduler_job_config",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    job_key = table.Column<string>(type: "VARCHAR(80)", nullable: false),
                    schedule_type = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    every_value = table.Column<int>(type: "INTEGER", nullable: true),
                    unit = table.Column<string>(type: "VARCHAR(16)", nullable: true),
                    run_at = table.Column<string>(type: "VARCHAR(5)", nullable: true),
                    weekday = table.Column<string>(type: "VARCHAR(12)", nullable: true),
                    timezone = table.Column<string>(type: "VARCHAR(64)", nullable: false),
                    enabled = table.Column<bool>(type: "BOOLEAN", nullable: false),
                    updated_by = table.Column<string>(type: "VARCHAR(128)", nullable: true),
                    updated_at = table.Column<string>(type: "DATETIME", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_scheduler_job_config", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "shift_logs",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    analyst = table.Column<string>(type: "VARCHAR", nullable: true),
                    author_role = table.Column<string>(type: "VARCHAR", nullable: true),
                    shift_date = table.Column<string>(type: "DATETIME", nullable: true),
                    shift_period = table.Column<string>(type: "VARCHAR", nullable: true),
                    content = table.Column<string>(type: "TEXT", nullable: true),
                    created_at = table.Column<string>(type: "DATETIME", nullable: true),
                    is_deleted = table.Column<bool>(type: "BOOLEAN", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_shift_logs", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "software_assets",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    name = table.Column<string>(type: "VARCHAR", nullable: true),
                    last_updated = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_software_assets", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "solarwinds_alerts",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    event_type = table.Column<string>(type: "VARCHAR", nullable: true),
                    severity = table.Column<string>(type: "VARCHAR", nullable: true),
                    node_name = table.Column<string>(type: "VARCHAR", nullable: true),
                    ip_address = table.Column<string>(type: "VARCHAR", nullable: true),
                    status = table.Column<string>(type: "VARCHAR", nullable: true),
                    sw_timestamp = table.Column<string>(type: "VARCHAR", nullable: true),
                    details = table.Column<string>(type: "TEXT", nullable: true),
                    node_link = table.Column<string>(type: "VARCHAR", nullable: true),
                    raw_payload = table.Column<string>(type: "JSON", nullable: true),
                    mapped_location = table.Column<string>(type: "VARCHAR", nullable: true),
                    received_at = table.Column<string>(type: "DATETIME", nullable: true),
                    resolved_at = table.Column<string>(type: "DATETIME", nullable: true),
                    is_dispatched = table.Column<bool>(type: "BOOLEAN", nullable: true),
                    is_ticketed = table.Column<bool>(type: "BOOLEAN", nullable: true),
                    is_correlated = table.Column<bool>(type: "BOOLEAN", nullable: true),
                    ai_root_cause = table.Column<string>(type: "TEXT", nullable: true),
                    device_type = table.Column<string>(type: "VARCHAR", nullable: true),
                    event_category = table.Column<string>(type: "VARCHAR", nullable: true),
                    acknowledged_by = table.Column<string>(type: "VARCHAR", nullable: true),
                    acknowledged_at = table.Column<string>(type: "DATETIME", nullable: true),
                    dispatched_by = table.Column<string>(type: "VARCHAR", nullable: true),
                    dispatched_at = table.Column<string>(type: "DATETIME", nullable: true),
                    needs_dispatch = table.Column<bool>(type: "BOOLEAN", nullable: false, defaultValueSql: "0"),
                    onpage_sent_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_solarwinds_alerts", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "system_config",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    llm_endpoint = table.Column<string>(type: "VARCHAR", nullable: true),
                    llm_api_key = table.Column<string>(type: "VARCHAR", nullable: true),
                    llm_model_name = table.Column<string>(type: "VARCHAR", nullable: true),
                    is_active = table.Column<bool>(type: "BOOLEAN", nullable: true),
                    tech_stack = table.Column<string>(type: "TEXT", nullable: true),
                    monitored_asns = table.Column<string>(type: "VARCHAR", nullable: true),
                    rolling_summary = table.Column<string>(type: "TEXT", nullable: true),
                    rolling_summary_time = table.Column<string>(type: "DATETIME", nullable: true),
                    smtp_server = table.Column<string>(type: "VARCHAR", nullable: true),
                    smtp_port = table.Column<int>(type: "INTEGER", nullable: true),
                    smtp_username = table.Column<string>(type: "VARCHAR", nullable: true),
                    smtp_password = table.Column<string>(type: "VARCHAR", nullable: true),
                    smtp_sender = table.Column<string>(type: "VARCHAR", nullable: true),
                    smtp_recipient = table.Column<string>(type: "VARCHAR", nullable: true),
                    smtp_enabled = table.Column<bool>(type: "BOOLEAN", nullable: true),
                    baseline_override_cyber = table.Column<double>(type: "FLOAT", nullable: true),
                    baseline_override_phys = table.Column<double>(type: "FLOAT", nullable: true),
                    unified_brief = table.Column<string>(type: "TEXT", nullable: true),
                    unified_brief_time = table.Column<string>(type: "DATETIME", nullable: true),
                    global_brief = table.Column<string>(type: "TEXT", nullable: true),
                    global_brief_time = table.Column<string>(type: "DATETIME", nullable: true),
                    internal_brief = table.Column<string>(type: "TEXT", nullable: true),
                    internal_brief_time = table.Column<string>(type: "DATETIME", nullable: true),
                    last_global_risk = table.Column<string>(type: "VARCHAR", nullable: true),
                    last_internal_risk = table.Column<string>(type: "VARCHAR", nullable: true),
                    last_risk_alert_time = table.Column<string>(type: "DATETIME", nullable: true),
                    sys_countermeasures = table.Column<int>(type: "INTEGER", nullable: true),
                    net_countermeasures = table.Column<int>(type: "INTEGER", nullable: true),
                    failed_login_alert_enabled = table.Column<bool>(type: "BOOLEAN", nullable: false),
                    failed_login_alert_recipients = table.Column<string>(type: "TEXT", nullable: false),
                    failed_login_alert_threshold = table.Column<int>(type: "INTEGER", nullable: false),
                    failed_login_alert_window_minutes = table.Column<int>(type: "INTEGER", nullable: false),
                    failed_login_alert_last_sent = table.Column<string>(type: "DATETIME", nullable: true),
                    scoring_mode = table.Column<string>(type: "VARCHAR", nullable: true),
                    cyber_criticality_override = table.Column<int>(type: "INTEGER", nullable: true),
                    cyber_lethality_override = table.Column<int>(type: "INTEGER", nullable: true),
                    physical_criticality_override = table.Column<int>(type: "INTEGER", nullable: true),
                    physical_lethality_override = table.Column<int>(type: "INTEGER", nullable: true),
                    internal_criticality_override = table.Column<int>(type: "INTEGER", nullable: true),
                    internal_lethality_override = table.Column<int>(type: "INTEGER", nullable: true),
                    global_risk_offset = table.Column<int>(type: "INTEGER", nullable: true),
                    internal_risk_offset = table.Column<int>(type: "INTEGER", nullable: true),
                    alerted_eq_ids = table.Column<string>(type: "TEXT", nullable: true),
                    alerted_wildfire_ids = table.Column<string>(type: "TEXT", nullable: true),
                    wildfire_proximity_state = table.Column<string>(type: "TEXT", nullable: true),
                    llm_context_window = table.Column<int>(type: "INTEGER", nullable: true),
                    public_app_url = table.Column<string>(type: "VARCHAR", nullable: true),
                    permission_catalog_version = table.Column<int>(type: "INTEGER", nullable: false),
                    scheduler_revision = table.Column<int>(type: "INTEGER", nullable: false),
                    scheduler_applied_revision = table.Column<int>(type: "INTEGER", nullable: false),
                    llm_provider = table.Column<string>(type: "VARCHAR(32)", nullable: false, defaultValue: "openai_compatible"),
                    risk_alert_recipients = table.Column<string>(type: "TEXT", nullable: true),
                    remedyforce_ticket_email = table.Column<string>(type: "TEXT", nullable: true),
                    noc_notify_email = table.Column<string>(type: "TEXT", nullable: true),
                    noc_onpage_email = table.Column<string>(type: "TEXT", nullable: true),
                    itnetwork_onpage_email = table.Column<string>(type: "TEXT", nullable: true),
                    elastic_url = table.Column<string>(type: "TEXT", nullable: true),
                    elastic_api_key = table.Column<string>(type: "TEXT", nullable: true),
                    elastic_verify_certs = table.Column<bool>(type: "BOOLEAN", nullable: true),
                    elastic_ca_certs = table.Column<string>(type: "TEXT", nullable: true),
                    elastic_request_timeout = table.Column<double>(type: "FLOAT", nullable: true),
                    elastic_max_results = table.Column<int>(type: "INTEGER", nullable: true),
                    crime_alert_sms = table.Column<string>(type: "TEXT", nullable: true),
                    crime_alert_email = table.Column<string>(type: "TEXT", nullable: true),
                    active_smtp_provider = table.Column<string>(type: "VARCHAR(16)", nullable: false, defaultValue: "smtp"),
                    gmail_smtp_username = table.Column<string>(type: "VARCHAR(254)", nullable: true),
                    gmail_smtp_password = table.Column<string>(type: "TEXT", nullable: true),
                    gmail_smtp_sender = table.Column<string>(type: "VARCHAR(254)", nullable: true),
                    gmail_smtp_enabled = table.Column<bool>(type: "BOOLEAN", nullable: false, defaultValueSql: "0"),
                    gmail_smtp_client_id = table.Column<string>(type: "VARCHAR(255)", nullable: true),
                    gmail_smtp_client_secret = table.Column<string>(type: "TEXT", nullable: true),
                    gmail_smtp_refresh_token = table.Column<string>(type: "TEXT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_system_config", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "timeline_events",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    timestamp = table.Column<string>(type: "DATETIME", nullable: true),
                    source = table.Column<string>(type: "VARCHAR", nullable: true),
                    event_type = table.Column<string>(type: "VARCHAR", nullable: true),
                    message = table.Column<string>(type: "VARCHAR", nullable: true),
                    site_name = table.Column<string>(type: "VARCHAR(255)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_timeline_events", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "user_weather_prefs",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    username = table.Column<string>(type: "VARCHAR", nullable: true),
                    alert_type = table.Column<string>(type: "VARCHAR", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_user_weather_prefs", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "users",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    username = table.Column<string>(type: "VARCHAR", nullable: true),
                    password_hash = table.Column<string>(type: "VARCHAR", nullable: true),
                    role = table.Column<string>(type: "VARCHAR", nullable: true),
                    session_token = table.Column<string>(type: "VARCHAR", nullable: true),
                    full_name = table.Column<string>(type: "VARCHAR", nullable: true),
                    job_title = table.Column<string>(type: "VARCHAR", nullable: true),
                    contact_info = table.Column<string>(type: "VARCHAR", nullable: true),
                    default_shift = table.Column<string>(type: "VARCHAR", nullable: true),
                    theme = table.Column<string>(type: "VARCHAR", nullable: true),
                    account_type = table.Column<string>(type: "VARCHAR(20)", nullable: false),
                    email = table.Column<string>(type: "VARCHAR(254)", nullable: true),
                    email_normalized = table.Column<string>(type: "VARCHAR(254)", nullable: true),
                    email_verified_at = table.Column<string>(type: "DATETIME", nullable: true),
                    is_active = table.Column<bool>(type: "BOOLEAN", nullable: false),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false),
                    last_login_at = table.Column<string>(type: "DATETIME", nullable: true),
                    last_activity_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_users", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "monitored_location_contacts",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    monitored_location_id = table.Column<int>(type: "INTEGER", nullable: false),
                    name = table.Column<string>(type: "VARCHAR(128)", nullable: true),
                    phone = table.Column<string>(type: "VARCHAR(64)", nullable: true),
                    email = table.Column<string>(type: "VARCHAR(254)", nullable: true),
                    sort_order = table.Column<int>(type: "INTEGER", nullable: false, defaultValueSql: "0")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_monitored_location_contacts", x => x.id);
                    table.ForeignKey(
                        name: "FK_monitored_location_contacts_monitored_locations_monitored_location_id",
                        column: x => x.monitored_location_id,
                        principalTable: "monitored_locations",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "account_audit_events",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    actor_user_id = table.Column<int>(type: "INTEGER", nullable: true),
                    subject_user_id = table.Column<int>(type: "INTEGER", nullable: true),
                    event_type = table.Column<string>(type: "VARCHAR(64)", nullable: false),
                    event_detail = table.Column<string>(type: "JSON", nullable: false),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_account_audit_events", x => x.id);
                    table.ForeignKey(
                        name: "FK_account_audit_events_users_actor_user_id",
                        column: x => x.actor_user_id,
                        principalTable: "users",
                        principalColumn: "id");
                    table.ForeignKey(
                        name: "FK_account_audit_events_users_subject_user_id",
                        column: x => x.subject_user_id,
                        principalTable: "users",
                        principalColumn: "id");
                });

            migrationBuilder.CreateTable(
                name: "email_change_requests",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    user_id = table.Column<int>(type: "INTEGER", nullable: false),
                    requested_email = table.Column<string>(type: "VARCHAR(254)", nullable: false),
                    requested_email_normalized = table.Column<string>(type: "VARCHAR(254)", nullable: false),
                    status = table.Column<string>(type: "VARCHAR(32)", nullable: false),
                    requested_at = table.Column<string>(type: "DATETIME", nullable: false),
                    reviewed_by_id = table.Column<int>(type: "INTEGER", nullable: true),
                    reviewed_at = table.Column<string>(type: "DATETIME", nullable: true),
                    decision_reason = table.Column<string>(type: "TEXT", nullable: true),
                    verification_token_hash = table.Column<string>(type: "VARCHAR(64)", nullable: true),
                    verification_expires_at = table.Column<string>(type: "DATETIME", nullable: true),
                    verified_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_email_change_requests", x => x.id);
                    table.ForeignKey(
                        name: "FK_email_change_requests_users_reviewed_by_id",
                        column: x => x.reviewed_by_id,
                        principalTable: "users",
                        principalColumn: "id");
                    table.ForeignKey(
                        name: "FK_email_change_requests_users_user_id",
                        column: x => x.user_id,
                        principalTable: "users",
                        principalColumn: "id");
                });

            migrationBuilder.CreateTable(
                name: "operational_email_signatures",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    name = table.Column<string>(type: "VARCHAR(100)", nullable: false),
                    content = table.Column<string>(type: "TEXT", nullable: false),
                    is_active = table.Column<bool>(type: "BOOLEAN", nullable: false),
                    is_default = table.Column<bool>(type: "BOOLEAN", nullable: false),
                    created_by_user_id = table.Column<int>(type: "INTEGER", nullable: true),
                    updated_by_user_id = table.Column<int>(type: "INTEGER", nullable: true),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_at = table.Column<string>(type: "DATETIME", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_operational_email_signatures", x => x.id);
                    table.UniqueConstraint("AK_operational_email_signatures_name", x => x.name);
                    table.ForeignKey(
                        name: "FK_operational_email_signatures_users_created_by_user_id",
                        column: x => x.created_by_user_id,
                        principalTable: "users",
                        principalColumn: "id");
                    table.ForeignKey(
                        name: "FK_operational_email_signatures_users_updated_by_user_id",
                        column: x => x.updated_by_user_id,
                        principalTable: "users",
                        principalColumn: "id");
                });

            migrationBuilder.CreateTable(
                name: "operational_email_templates",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    template_key = table.Column<string>(type: "VARCHAR(64)", nullable: false),
                    label = table.Column<string>(type: "VARCHAR(128)", nullable: false),
                    description = table.Column<string>(type: "TEXT", nullable: false),
                    default_subject = table.Column<string>(type: "VARCHAR(500)", nullable: false),
                    default_body = table.Column<string>(type: "TEXT", nullable: false),
                    default_to = table.Column<string>(type: "TEXT", nullable: false),
                    default_cc = table.Column<string>(type: "TEXT", nullable: false),
                    default_bcc = table.Column<string>(type: "TEXT", nullable: false),
                    updated_by_user_id = table.Column<int>(type: "INTEGER", nullable: true),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_at = table.Column<string>(type: "DATETIME", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_operational_email_templates", x => x.id);
                    table.UniqueConstraint("AK_operational_email_templates_template_key", x => x.template_key);
                    table.ForeignKey(
                        name: "FK_operational_email_templates_users_updated_by_user_id",
                        column: x => x.updated_by_user_id,
                        principalTable: "users",
                        principalColumn: "id");
                });

            migrationBuilder.CreateTable(
                name: "password_reset_requests",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    user_id = table.Column<int>(type: "INTEGER", nullable: true),
                    identifier_hash = table.Column<string>(type: "VARCHAR(64)", nullable: false),
                    requester_ip = table.Column<string>(type: "VARCHAR(64)", nullable: true),
                    status = table.Column<string>(type: "VARCHAR(32)", nullable: false),
                    requested_at = table.Column<string>(type: "DATETIME", nullable: false),
                    reviewed_by_id = table.Column<int>(type: "INTEGER", nullable: true),
                    reviewed_at = table.Column<string>(type: "DATETIME", nullable: true),
                    decision_reason = table.Column<string>(type: "TEXT", nullable: true),
                    reset_email_sent_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_password_reset_requests", x => x.id);
                    table.ForeignKey(
                        name: "FK_password_reset_requests_users_reviewed_by_id",
                        column: x => x.reviewed_by_id,
                        principalTable: "users",
                        principalColumn: "id");
                    table.ForeignKey(
                        name: "FK_password_reset_requests_users_user_id",
                        column: x => x.user_id,
                        principalTable: "users",
                        principalColumn: "id");
                });

            migrationBuilder.CreateTable(
                name: "user_sessions",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    user_id = table.Column<int>(type: "INTEGER", nullable: false),
                    token = table.Column<string>(type: "VARCHAR", nullable: false),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_user_sessions", x => x.id);
                    table.ForeignKey(
                        name: "FK_user_sessions_users_user_id",
                        column: x => x.user_id,
                        principalTable: "users",
                        principalColumn: "id");
                });

            migrationBuilder.CreateTable(
                name: "operational_emails",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    template_key = table.Column<string>(type: "VARCHAR(64)", nullable: false),
                    created_by_user_id = table.Column<int>(type: "INTEGER", nullable: true),
                    parent_email_id = table.Column<int>(type: "INTEGER", nullable: true),
                    subject = table.Column<string>(type: "VARCHAR(500)", nullable: false),
                    body = table.Column<string>(type: "TEXT", nullable: false),
                    fields_json = table.Column<string>(type: "JSON", nullable: false),
                    to_recipients = table.Column<string>(type: "JSON", nullable: false),
                    cc_recipients = table.Column<string>(type: "JSON", nullable: false),
                    bcc_recipients = table.Column<string>(type: "JSON", nullable: false),
                    schedule_type = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    timezone = table.Column<string>(type: "VARCHAR(64)", nullable: false),
                    scheduled_at = table.Column<string>(type: "DATETIME", nullable: true),
                    recurrence_time = table.Column<string>(type: "VARCHAR(5)", nullable: true),
                    recurrence_weekday = table.Column<int>(type: "INTEGER", nullable: true),
                    next_run_at = table.Column<string>(type: "DATETIME", nullable: true),
                    processing_started_at = table.Column<string>(type: "DATETIME", nullable: true),
                    status = table.Column<string>(type: "VARCHAR(24)", nullable: false),
                    last_sent_at = table.Column<string>(type: "DATETIME", nullable: true),
                    last_error = table.Column<string>(type: "TEXT", nullable: true),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false),
                    updated_at = table.Column<string>(type: "DATETIME", nullable: false),
                    signature_id = table.Column<int>(type: "INTEGER", nullable: true),
                    signature_name = table.Column<string>(type: "VARCHAR(100)", nullable: true),
                    signature_content = table.Column<string>(type: "TEXT", nullable: true),
                    group_id = table.Column<string>(type: "VARCHAR(36)", nullable: true),
                    group_company = table.Column<string>(type: "VARCHAR(200)", nullable: true),
                    bcc_copy_only = table.Column<bool>(type: "BOOLEAN", nullable: false, defaultValueSql: "0")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_operational_emails", x => x.id);
                    table.ForeignKey(
                        name: "FK_operational_emails_operational_email_signatures_signature_id",
                        column: x => x.signature_id,
                        principalTable: "operational_email_signatures",
                        principalColumn: "id");
                    table.ForeignKey(
                        name: "FK_operational_emails_operational_emails_parent_email_id",
                        column: x => x.parent_email_id,
                        principalTable: "operational_emails",
                        principalColumn: "id");
                    table.ForeignKey(
                        name: "FK_operational_emails_users_created_by_user_id",
                        column: x => x.created_by_user_id,
                        principalTable: "users",
                        principalColumn: "id");
                });

            migrationBuilder.CreateTable(
                name: "password_reset_tokens",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    request_id = table.Column<int>(type: "INTEGER", nullable: false),
                    user_id = table.Column<int>(type: "INTEGER", nullable: false),
                    token_hash = table.Column<string>(type: "VARCHAR(64)", nullable: false),
                    created_at = table.Column<string>(type: "DATETIME", nullable: false),
                    expires_at = table.Column<string>(type: "DATETIME", nullable: false),
                    used_at = table.Column<string>(type: "DATETIME", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_password_reset_tokens", x => x.id);
                    table.ForeignKey(
                        name: "FK_password_reset_tokens_password_reset_requests_request_id",
                        column: x => x.request_id,
                        principalTable: "password_reset_requests",
                        principalColumn: "id");
                    table.ForeignKey(
                        name: "FK_password_reset_tokens_users_user_id",
                        column: x => x.user_id,
                        principalTable: "users",
                        principalColumn: "id");
                });

            migrationBuilder.CreateTable(
                name: "operational_email_attachments",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    operational_email_id = table.Column<int>(type: "INTEGER", nullable: false),
                    filename = table.Column<string>(type: "VARCHAR(120)", nullable: false),
                    content_type = table.Column<string>(type: "VARCHAR(100)", nullable: false),
                    content = table.Column<byte[]>(type: "BLOB", nullable: false),
                    size_bytes = table.Column<int>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_operational_email_attachments", x => x.id);
                    table.ForeignKey(
                        name: "FK_operational_email_attachments_operational_emails_operational_email_id",
                        column: x => x.operational_email_id,
                        principalTable: "operational_emails",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "operational_email_deliveries",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    operational_email_id = table.Column<int>(type: "INTEGER", nullable: false),
                    status = table.Column<string>(type: "VARCHAR(16)", nullable: false),
                    sender_address = table.Column<string>(type: "VARCHAR(254)", nullable: true),
                    to_recipients = table.Column<string>(type: "JSON", nullable: false),
                    cc_recipients = table.Column<string>(type: "JSON", nullable: false),
                    bcc_recipients = table.Column<string>(type: "JSON", nullable: false),
                    subject = table.Column<string>(type: "VARCHAR(500)", nullable: false),
                    body = table.Column<string>(type: "TEXT", nullable: false),
                    fields_json = table.Column<string>(type: "JSON", nullable: false),
                    attachment_names = table.Column<string>(type: "JSON", nullable: false),
                    attempted_at = table.Column<string>(type: "DATETIME", nullable: false),
                    sent_at = table.Column<string>(type: "DATETIME", nullable: true),
                    error_message = table.Column<string>(type: "TEXT", nullable: true),
                    signature_id = table.Column<int>(type: "INTEGER", nullable: true),
                    signature_name = table.Column<string>(type: "VARCHAR(100)", nullable: true),
                    smtp_provider = table.Column<string>(type: "VARCHAR(16)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_operational_email_deliveries", x => x.id);
                    table.ForeignKey(
                        name: "FK_operational_email_deliveries_operational_email_signatures_signature_id",
                        column: x => x.signature_id,
                        principalTable: "operational_email_signatures",
                        principalColumn: "id");
                    table.ForeignKey(
                        name: "FK_operational_email_deliveries_operational_emails_operational_email_id",
                        column: x => x.operational_email_id,
                        principalTable: "operational_emails",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "ix_account_audit_events_actor_user_id",
                table: "account_audit_events",
                column: "actor_user_id");

            migrationBuilder.CreateIndex(
                name: "ix_account_audit_events_created_at",
                table: "account_audit_events",
                column: "created_at");

            migrationBuilder.CreateIndex(
                name: "ix_account_audit_events_event_type",
                table: "account_audit_events",
                column: "event_type");

            migrationBuilder.CreateIndex(
                name: "ix_account_audit_events_id",
                table: "account_audit_events",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_account_audit_events_subject_user_id",
                table: "account_audit_events",
                column: "subject_user_id");

            migrationBuilder.CreateIndex(
                name: "ix_articles_category",
                table: "articles",
                column: "category");

            migrationBuilder.CreateIndex(
                name: "ix_articles_enrichment_status",
                table: "articles",
                column: "enrichment_status");

            migrationBuilder.CreateIndex(
                name: "ix_articles_id",
                table: "articles",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_articles_ingested_at",
                table: "articles",
                column: "ingested_at");

            migrationBuilder.CreateIndex(
                name: "ix_articles_is_pinned",
                table: "articles",
                column: "is_pinned");

            migrationBuilder.CreateIndex(
                name: "ix_articles_link",
                table: "articles",
                column: "link",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_articles_published_date",
                table: "articles",
                column: "published_date");

            migrationBuilder.CreateIndex(
                name: "ix_articles_published_score_pinned",
                table: "articles",
                columns: new[] { "published_date", "score", "is_pinned" });

            migrationBuilder.CreateIndex(
                name: "ix_articles_score",
                table: "articles",
                column: "score");

            migrationBuilder.CreateIndex(
                name: "ix_articles_source",
                table: "articles",
                column: "source");

            migrationBuilder.CreateIndex(
                name: "ix_bgp_anomalies_asn",
                table: "bgp_anomalies",
                column: "asn");

            migrationBuilder.CreateIndex(
                name: "ix_bgp_anomalies_id",
                table: "bgp_anomalies",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_bgp_anomalies_is_resolved",
                table: "bgp_anomalies",
                column: "is_resolved");

            migrationBuilder.CreateIndex(
                name: "ix_cloud_outages_id",
                table: "cloud_outages",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_cloud_outages_is_resolved",
                table: "cloud_outages",
                column: "is_resolved");

            migrationBuilder.CreateIndex(
                name: "ix_cloud_outages_provider",
                table: "cloud_outages",
                column: "provider");

            migrationBuilder.CreateIndex(
                name: "ix_cloud_outages_resolved_updated",
                table: "cloud_outages",
                columns: new[] { "is_resolved", "updated_at" });

            migrationBuilder.CreateIndex(
                name: "ix_cloud_outages_updated_at",
                table: "cloud_outages",
                column: "updated_at");

            migrationBuilder.CreateIndex(
                name: "uq_cloud_outages_provider_external_id",
                table: "cloud_outages",
                columns: new[] { "provider", "external_id" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_crime_incidents_id",
                table: "crime_incidents",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_crime_incidents_is_alert_dispatched",
                table: "crime_incidents",
                column: "is_alert_dispatched");

            migrationBuilder.CreateIndex(
                name: "ix_crime_incidents_timestamp",
                table: "crime_incidents",
                column: "timestamp");

            migrationBuilder.CreateIndex(
                name: "ix_crime_timestamp_category_distance",
                table: "crime_incidents",
                columns: new[] { "timestamp", "category", "distance_miles" });

            migrationBuilder.CreateIndex(
                name: "ix_cve_items_cve_id",
                table: "cve_items",
                column: "cve_id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_cve_items_date_added",
                table: "cve_items",
                column: "date_added");

            migrationBuilder.CreateIndex(
                name: "ix_cve_items_id",
                table: "cve_items",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_cve_items_product",
                table: "cve_items",
                column: "product");

            migrationBuilder.CreateIndex(
                name: "ix_cve_items_vendor",
                table: "cve_items",
                column: "vendor");

            migrationBuilder.CreateIndex(
                name: "ix_daily_briefings_id",
                table: "daily_briefings",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_daily_briefings_report_date",
                table: "daily_briefings",
                column: "report_date",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_daily_threat_scores_id",
                table: "daily_threat_scores",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_daily_threat_scores_record_date",
                table: "daily_threat_scores",
                column: "record_date",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_elastic_events_severity",
                table: "elastic_events",
                column: "severity");

            migrationBuilder.CreateIndex(
                name: "ix_elastic_events_timestamp",
                table: "elastic_events",
                column: "timestamp");

            migrationBuilder.CreateIndex(
                name: "ix_email_change_requests_id",
                table: "email_change_requests",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_email_change_requests_requested_at",
                table: "email_change_requests",
                column: "requested_at");

            migrationBuilder.CreateIndex(
                name: "ix_email_change_requests_requested_email_normalized",
                table: "email_change_requests",
                column: "requested_email_normalized");

            migrationBuilder.CreateIndex(
                name: "ix_email_change_requests_status",
                table: "email_change_requests",
                column: "status");

            migrationBuilder.CreateIndex(
                name: "ix_email_change_requests_user_id",
                table: "email_change_requests",
                column: "user_id");

            migrationBuilder.CreateIndex(
                name: "ix_email_change_requests_user_status",
                table: "email_change_requests",
                columns: new[] { "user_id", "status" });

            migrationBuilder.CreateIndex(
                name: "ix_email_change_requests_verification_token_hash",
                table: "email_change_requests",
                column: "verification_token_hash",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_extracted_iocs_article_id",
                table: "extracted_iocs",
                column: "article_id");

            migrationBuilder.CreateIndex(
                name: "ix_extracted_iocs_detected_at",
                table: "extracted_iocs",
                column: "detected_at");

            migrationBuilder.CreateIndex(
                name: "ix_extracted_iocs_id",
                table: "extracted_iocs",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_extracted_iocs_indicator_type",
                table: "extracted_iocs",
                column: "indicator_type");

            migrationBuilder.CreateIndex(
                name: "ix_extracted_iocs_indicator_value",
                table: "extracted_iocs",
                column: "indicator_value");

            migrationBuilder.CreateIndex(
                name: "ix_failed_login_attempts_attempted_at",
                table: "failed_login_attempts",
                column: "attempted_at");

            migrationBuilder.CreateIndex(
                name: "ix_failed_login_attempts_id",
                table: "failed_login_attempts",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_feed_sources_id",
                table: "feed_sources",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_feed_sources_url",
                table: "feed_sources",
                column: "url",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_fiber_email_contacts_id",
                table: "fiber_email_contacts",
                column: "id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_geojson_cache_feed_name",
                table: "geojson_cache",
                column: "feed_name");

            migrationBuilder.CreateIndex(
                name: "ix_hardware_assets_asset_name",
                table: "hardware_assets",
                column: "asset_name");

            migrationBuilder.CreateIndex(
                name: "ix_hardware_assets_id",
                table: "hardware_assets",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_hardware_assets_ip_address",
                table: "hardware_assets",
                column: "ip_address");

            migrationBuilder.CreateIndex(
                name: "ix_internal_risk_snapshots_id",
                table: "internal_risk_snapshots",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_internal_risk_snapshots_timestamp",
                table: "internal_risk_snapshots",
                column: "timestamp");

            migrationBuilder.CreateIndex(
                name: "ix_keywords_id",
                table: "keywords",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_keywords_word",
                table: "keywords",
                column: "word",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_monitored_location_contacts_monitored_location_id",
                table: "monitored_location_contacts",
                column: "monitored_location_id");

            migrationBuilder.CreateIndex(
                name: "ix_monitored_locations_district",
                table: "monitored_locations",
                column: "district");

            migrationBuilder.CreateIndex(
                name: "ix_monitored_locations_id",
                table: "monitored_locations",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_monitored_locations_loc_type",
                table: "monitored_locations",
                column: "loc_type");

            migrationBuilder.CreateIndex(
                name: "ix_monitored_locations_name",
                table: "monitored_locations",
                column: "name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_monitored_locations_priority",
                table: "monitored_locations",
                column: "priority");

            migrationBuilder.CreateIndex(
                name: "ix_network_order_circuits_id",
                table: "network_order_circuits",
                column: "id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_node_aliases_id",
                table: "node_aliases",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_node_aliases_node_pattern",
                table: "node_aliases",
                column: "node_pattern");

            migrationBuilder.CreateIndex(
                name: "ix_onpage_email_contacts_id",
                table: "onpage_email_contacts",
                column: "id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_attachments_id",
                table: "operational_email_attachments",
                column: "id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_attachments_operational_email_id",
                table: "operational_email_attachments",
                column: "operational_email_id");

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_deliveries_attempted_at",
                table: "operational_email_deliveries",
                column: "attempted_at");

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_deliveries_id",
                table: "operational_email_deliveries",
                column: "id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_deliveries_operational_email_id",
                table: "operational_email_deliveries",
                column: "operational_email_id");

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_deliveries_sent_at",
                table: "operational_email_deliveries",
                column: "sent_at");

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_deliveries_signature_id",
                table: "operational_email_deliveries",
                column: "signature_id");

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_deliveries_status",
                table: "operational_email_deliveries",
                column: "status");

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_signatures_id",
                table: "operational_email_signatures",
                column: "id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_signatures_is_active",
                table: "operational_email_signatures",
                column: "is_active");

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_signatures_is_default",
                table: "operational_email_signatures",
                column: "is_default");

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_signatures_name",
                table: "operational_email_signatures",
                column: "name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_templates_id",
                table: "operational_email_templates",
                column: "id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_operational_email_templates_template_key",
                table: "operational_email_templates",
                column: "template_key",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_created_at",
                table: "operational_emails",
                column: "created_at");

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_created_by_user_id",
                table: "operational_emails",
                column: "created_by_user_id");

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_due",
                table: "operational_emails",
                columns: new[] { "status", "next_run_at" });

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_group_id",
                table: "operational_emails",
                column: "group_id");

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_id",
                table: "operational_emails",
                column: "id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_next_run_at",
                table: "operational_emails",
                column: "next_run_at");

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_parent_email_id",
                table: "operational_emails",
                column: "parent_email_id");

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_schedule_type",
                table: "operational_emails",
                column: "schedule_type");

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_signature_id",
                table: "operational_emails",
                column: "signature_id");

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_status",
                table: "operational_emails",
                column: "status");

            migrationBuilder.CreateIndex(
                name: "ix_operational_emails_template_key",
                table: "operational_emails",
                column: "template_key");

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_requests_id",
                table: "password_reset_requests",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_requests_identifier_hash",
                table: "password_reset_requests",
                column: "identifier_hash");

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_requests_ip_time",
                table: "password_reset_requests",
                columns: new[] { "requester_ip", "requested_at" });

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_requests_requested_at",
                table: "password_reset_requests",
                column: "requested_at");

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_requests_requester_ip",
                table: "password_reset_requests",
                column: "requester_ip");

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_requests_status",
                table: "password_reset_requests",
                column: "status");

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_requests_user_id",
                table: "password_reset_requests",
                column: "user_id");

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_tokens_expires_at",
                table: "password_reset_tokens",
                column: "expires_at");

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_tokens_id",
                table: "password_reset_tokens",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_tokens_request_id",
                table: "password_reset_tokens",
                column: "request_id");

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_tokens_token_hash",
                table: "password_reset_tokens",
                column: "token_hash",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_password_reset_tokens_user_id",
                table: "password_reset_tokens",
                column: "user_id");

            migrationBuilder.CreateIndex(
                name: "ix_regional_hazards_expires_at",
                table: "regional_hazards",
                column: "expires_at");

            migrationBuilder.CreateIndex(
                name: "ix_regional_hazards_hazard_id",
                table: "regional_hazards",
                column: "hazard_id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_regional_hazards_id",
                table: "regional_hazards",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_regional_hazards_last_seen_at",
                table: "regional_hazards",
                column: "last_seen_at");

            migrationBuilder.CreateIndex(
                name: "ix_regional_hazards_status",
                table: "regional_hazards",
                column: "status");

            migrationBuilder.CreateIndex(
                name: "ix_regional_hazards_status_expires_at",
                table: "regional_hazards",
                columns: new[] { "status", "expires_at" });

            migrationBuilder.CreateIndex(
                name: "ix_regional_hazards_updated_at",
                table: "regional_hazards",
                column: "updated_at");

            migrationBuilder.CreateIndex(
                name: "ix_regional_outages_id",
                table: "regional_outages",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_regional_outages_is_resolved",
                table: "regional_outages",
                column: "is_resolved");

            migrationBuilder.CreateIndex(
                name: "ix_regional_outages_outage_type",
                table: "regional_outages",
                column: "outage_type");

            migrationBuilder.CreateIndex(
                name: "ix_registration_invites_email_normalized",
                table: "registration_invites",
                column: "email_normalized");

            migrationBuilder.CreateIndex(
                name: "ix_registration_invites_expires_at",
                table: "registration_invites",
                column: "expires_at");

            migrationBuilder.CreateIndex(
                name: "ix_registration_invites_id",
                table: "registration_invites",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_registration_invites_token_hash",
                table: "registration_invites",
                column: "token_hash",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_registration_invites_username",
                table: "registration_invites",
                column: "username");

            migrationBuilder.CreateIndex(
                name: "ix_roles_id",
                table: "roles",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_roles_name",
                table: "roles",
                column: "name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_saved_reports_created_at",
                table: "saved_reports",
                column: "created_at");

            migrationBuilder.CreateIndex(
                name: "ix_saved_reports_id",
                table: "saved_reports",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_saved_reports_title",
                table: "saved_reports",
                column: "title");

            migrationBuilder.CreateIndex(
                name: "ix_scheduler_job_config_id",
                table: "scheduler_job_config",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_scheduler_job_config_job_key",
                table: "scheduler_job_config",
                column: "job_key",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_shift_logs_analyst",
                table: "shift_logs",
                column: "analyst");

            migrationBuilder.CreateIndex(
                name: "ix_shift_logs_author_role",
                table: "shift_logs",
                column: "author_role");

            migrationBuilder.CreateIndex(
                name: "ix_shift_logs_deleted_created",
                table: "shift_logs",
                columns: new[] { "is_deleted", "created_at" });

            migrationBuilder.CreateIndex(
                name: "ix_shift_logs_id",
                table: "shift_logs",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_shift_logs_is_deleted",
                table: "shift_logs",
                column: "is_deleted");

            migrationBuilder.CreateIndex(
                name: "ix_shift_logs_shift_date",
                table: "shift_logs",
                column: "shift_date");

            migrationBuilder.CreateIndex(
                name: "ix_software_assets_id",
                table: "software_assets",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_software_assets_name",
                table: "software_assets",
                column: "name");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_device_type",
                table: "solarwinds_alerts",
                column: "device_type");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_event_type",
                table: "solarwinds_alerts",
                column: "event_type");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_id",
                table: "solarwinds_alerts",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_is_correlated",
                table: "solarwinds_alerts",
                column: "is_correlated");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_is_dispatched",
                table: "solarwinds_alerts",
                column: "is_dispatched");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_is_ticketed",
                table: "solarwinds_alerts",
                column: "is_ticketed");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_mapped_location",
                table: "solarwinds_alerts",
                column: "mapped_location");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_node_name",
                table: "solarwinds_alerts",
                column: "node_name");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_received_at",
                table: "solarwinds_alerts",
                column: "received_at");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_resolved_at",
                table: "solarwinds_alerts",
                column: "resolved_at");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_alerts_status",
                table: "solarwinds_alerts",
                column: "status");

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_node_ticketed_received",
                table: "solarwinds_alerts",
                columns: new[] { "node_name", "is_ticketed", "received_at" });

            migrationBuilder.CreateIndex(
                name: "ix_solarwinds_status_received",
                table: "solarwinds_alerts",
                columns: new[] { "status", "received_at" });

            migrationBuilder.CreateIndex(
                name: "ix_system_config_id",
                table: "system_config",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_timeline_events_event_type",
                table: "timeline_events",
                column: "event_type");

            migrationBuilder.CreateIndex(
                name: "ix_timeline_events_id",
                table: "timeline_events",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_timeline_events_site_name",
                table: "timeline_events",
                column: "site_name");

            migrationBuilder.CreateIndex(
                name: "ix_timeline_events_source",
                table: "timeline_events",
                column: "source");

            migrationBuilder.CreateIndex(
                name: "ix_timeline_events_timestamp",
                table: "timeline_events",
                column: "timestamp");

            migrationBuilder.CreateIndex(
                name: "ix_user_sessions_id",
                table: "user_sessions",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_user_sessions_token",
                table: "user_sessions",
                column: "token",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_user_sessions_user_id",
                table: "user_sessions",
                column: "user_id");

            migrationBuilder.CreateIndex(
                name: "ix_user_weather_prefs_id",
                table: "user_weather_prefs",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_user_weather_prefs_username",
                table: "user_weather_prefs",
                column: "username");

            migrationBuilder.CreateIndex(
                name: "ix_users_account_type",
                table: "users",
                column: "account_type");

            migrationBuilder.CreateIndex(
                name: "ix_users_id",
                table: "users",
                column: "id");

            migrationBuilder.CreateIndex(
                name: "ix_users_is_active",
                table: "users",
                column: "is_active");

            migrationBuilder.CreateIndex(
                name: "ix_users_last_activity_at",
                table: "users",
                column: "last_activity_at");

            migrationBuilder.CreateIndex(
                name: "ix_users_last_login_at",
                table: "users",
                column: "last_login_at");

            migrationBuilder.CreateIndex(
                name: "ix_users_role",
                table: "users",
                column: "role");

            migrationBuilder.CreateIndex(
                name: "ix_users_session_token",
                table: "users",
                column: "session_token");

            migrationBuilder.CreateIndex(
                name: "ix_users_username",
                table: "users",
                column: "username",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "uq_users_email_normalized",
                table: "users",
                column: "email_normalized",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "account_audit_events");

            migrationBuilder.DropTable(
                name: "articles");

            migrationBuilder.DropTable(
                name: "bgp_anomalies");

            migrationBuilder.DropTable(
                name: "cloud_outages");

            migrationBuilder.DropTable(
                name: "crime_incidents");

            migrationBuilder.DropTable(
                name: "cve_items");

            migrationBuilder.DropTable(
                name: "daily_briefings");

            migrationBuilder.DropTable(
                name: "daily_threat_scores");

            migrationBuilder.DropTable(
                name: "elastic_events");

            migrationBuilder.DropTable(
                name: "email_change_requests");

            migrationBuilder.DropTable(
                name: "extracted_iocs");

            migrationBuilder.DropTable(
                name: "failed_login_attempts");

            migrationBuilder.DropTable(
                name: "feed_sources");

            migrationBuilder.DropTable(
                name: "fiber_email_contacts");

            migrationBuilder.DropTable(
                name: "geojson_cache");

            migrationBuilder.DropTable(
                name: "hardware_assets");

            migrationBuilder.DropTable(
                name: "internal_risk_snapshots");

            migrationBuilder.DropTable(
                name: "keywords");

            migrationBuilder.DropTable(
                name: "microsoft_365_status_state");

            migrationBuilder.DropTable(
                name: "monitored_location_contacts");

            migrationBuilder.DropTable(
                name: "network_order_circuits");

            migrationBuilder.DropTable(
                name: "node_aliases");

            migrationBuilder.DropTable(
                name: "onpage_email_contacts");

            migrationBuilder.DropTable(
                name: "operational_email_attachments");

            migrationBuilder.DropTable(
                name: "operational_email_deliveries");

            migrationBuilder.DropTable(
                name: "operational_email_templates");

            migrationBuilder.DropTable(
                name: "password_reset_tokens");

            migrationBuilder.DropTable(
                name: "regional_hazards");

            migrationBuilder.DropTable(
                name: "regional_outages");

            migrationBuilder.DropTable(
                name: "registration_invites");

            migrationBuilder.DropTable(
                name: "roles");

            migrationBuilder.DropTable(
                name: "saved_reports");

            migrationBuilder.DropTable(
                name: "scheduler_job_config");

            migrationBuilder.DropTable(
                name: "shift_logs");

            migrationBuilder.DropTable(
                name: "software_assets");

            migrationBuilder.DropTable(
                name: "solarwinds_alerts");

            migrationBuilder.DropTable(
                name: "system_config");

            migrationBuilder.DropTable(
                name: "timeline_events");

            migrationBuilder.DropTable(
                name: "user_sessions");

            migrationBuilder.DropTable(
                name: "user_weather_prefs");

            migrationBuilder.DropTable(
                name: "monitored_locations");

            migrationBuilder.DropTable(
                name: "operational_emails");

            migrationBuilder.DropTable(
                name: "password_reset_requests");

            migrationBuilder.DropTable(
                name: "operational_email_signatures");

            migrationBuilder.DropTable(
                name: "users");
        }
    }
}
