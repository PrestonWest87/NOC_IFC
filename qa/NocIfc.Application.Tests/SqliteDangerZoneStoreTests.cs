using NocIfc.Domain.Identity;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteDangerZoneStoreTests
{
    [Fact]
    public async Task ClearsOnlyNamedAllowlistedTablesAndRelatedSiteContacts()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-danger-zone-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = """
                    CREATE TABLE monitored_locations (id INTEGER PRIMARY KEY, current_spc_risk TEXT);
                    CREATE TABLE monitored_location_contacts (id INTEGER PRIMARY KEY, monitored_location_id INTEGER);
                    CREATE TABLE equipment (id INTEGER PRIMARY KEY, name TEXT, category TEXT, status TEXT, status_description TEXT,
                        location_kind TEXT, site_id INTEGER, tech_id INTEGER, offsite_custodian TEXT, is_permanent INTEGER DEFAULT 0,
                        created_at DATETIME, updated_at DATETIME, updated_by TEXT);
                    CREATE TABLE personnel (id INTEGER PRIMARY KEY, name TEXT, email TEXT, phone TEXT, status TEXT, site_kind TEXT,
                        site_id INTEGER, created_at DATETIME, updated_at DATETIME, updated_by TEXT);
                    CREATE TABLE system_config (id INTEGER PRIMARY KEY, resource_home_base_site_id INTEGER);
                    CREATE TABLE resource_site_statuses (site_id INTEGER PRIMARY KEY, status TEXT, updated_at DATETIME, updated_by TEXT);
                    CREATE TABLE account_audit_events (id INTEGER PRIMARY KEY, actor_user_id INTEGER, subject_user_id INTEGER,
                        event_type TEXT, event_detail TEXT, created_at DATETIME);
                    CREATE TABLE articles (id INTEGER PRIMARY KEY);
                    CREATE TABLE extracted_iocs (id INTEGER PRIMARY KEY);
                    CREATE TABLE feed_sources (id INTEGER PRIMARY KEY);
                    CREATE TABLE keywords (id INTEGER PRIMARY KEY);
                    CREATE TABLE cloud_outages (id INTEGER PRIMARY KEY);
                    CREATE TABLE crime_incidents (id INTEGER PRIMARY KEY);
                    CREATE TABLE regional_hazards (id INTEGER PRIMARY KEY);
                    CREATE TABLE geojson_cache (feed_name TEXT PRIMARY KEY);
                    CREATE TABLE timeline_events (id INTEGER PRIMARY KEY);
                    CREATE TABLE solarwinds_alerts (id INTEGER PRIMARY KEY);
                    INSERT INTO monitored_locations VALUES (1, 'High');
                    INSERT INTO monitored_location_contacts VALUES (1, 1);
                    INSERT INTO articles VALUES (1);
                    INSERT INTO extracted_iocs VALUES (1);
                    INSERT INTO feed_sources VALUES (1);
                    INSERT INTO keywords VALUES (1);
                    INSERT INTO cloud_outages VALUES (1);
                    INSERT INTO crime_incidents VALUES (1);
                    INSERT INTO regional_hazards VALUES (1);
                    INSERT INTO geojson_cache VALUES ('weather');
                    INSERT INTO timeline_events VALUES (1);
                    INSERT INTO solarwinds_alerts VALUES (1);
                    """;
                await setup.ExecuteNonQueryAsync();
            }

            var commands = new DangerZoneCommands(new SqliteDangerZoneStore(connections));
            await commands.ClearTablesAsync(["MonitoredLocation", "Article", "NotAllowed"], new AuthenticatedUser(1, "admin", "admin", [], [], []), CancellationToken.None);
            Assert.Equal(0, await CountAsync(connections, "monitored_locations"));
            Assert.Equal(0, await CountAsync(connections, "monitored_location_contacts"));
            Assert.Equal(0, await CountAsync(connections, "articles"));
            Assert.Equal(1, await CountAsync(connections, "extracted_iocs"));
            Assert.Equal(1, await CountAsync(connections, "cloud_outages"));
            await commands.DeleteRecordAsync("Keyword", 1, CancellationToken.None);
            Assert.Equal(0, await CountAsync(connections, "keywords"));
            await Assert.ThrowsAsync<ArgumentException>(
                () => commands.DeleteRecordAsync("NotAllowed", 1, CancellationToken.None));
            await Assert.ThrowsAsync<ArgumentException>(
                () => commands.DeleteRecordAsync("User", 1, CancellationToken.None));
            await Assert.ThrowsAsync<ArgumentException>(
                () => commands.DeleteRecordAsync("Role", 1, CancellationToken.None));

            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var seed = connection.CreateCommand();
                seed.CommandText = "INSERT INTO monitored_locations VALUES (2, 'High')";
                await seed.ExecuteNonQueryAsync();
            }
            await commands.ClearWeatherDataAsync(CancellationToken.None);
            Assert.Equal(0, await CountAsync(connections, "regional_hazards"));
            Assert.Equal(0, await CountAsync(connections, "geojson_cache"));
            Assert.Equal("None", await ScalarAsync(connections,
                "SELECT current_spc_risk FROM monitored_locations WHERE id = 2"));
            await commands.ClearCrimeDataAsync(CancellationToken.None);
            await commands.ClearTimelineEventsAsync(CancellationToken.None);
            await commands.ClearActiveAlertsAsync(CancellationToken.None);
            Assert.Equal(0, await CountAsync(connections, "crime_incidents"));
            Assert.Equal(0, await CountAsync(connections, "timeline_events"));
            Assert.Equal(0, await CountAsync(connections, "solarwinds_alerts"));
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    [Fact]
    public async Task MaintenancePrunesOldRowsAndExpiresReviewCredentials()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-maintenance-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = """
                    CREATE TABLE articles (id INTEGER PRIMARY KEY, score REAL, published_date DATETIME, is_pinned INTEGER);
                    CREATE TABLE solarwinds_alerts (id INTEGER PRIMARY KEY, status TEXT, received_at DATETIME, resolved_at DATETIME);
                    CREATE TABLE alert_trigger_daily (id INTEGER PRIMARY KEY, trigger_date DATETIME);
                    CREATE TABLE daily_briefings (id INTEGER PRIMARY KEY, report_date DATETIME);
                    CREATE TABLE daily_threat_scores (id INTEGER PRIMARY KEY, record_date DATETIME);
                    CREATE TABLE saved_reports (id INTEGER PRIMARY KEY, created_at DATETIME);
                    CREATE TABLE account_audit_events (id INTEGER PRIMARY KEY, created_at DATETIME);
                    CREATE TABLE shift_logs (id INTEGER PRIMARY KEY, created_at DATETIME, is_deleted INTEGER);
                    CREATE TABLE operational_emails (id INTEGER PRIMARY KEY, parent_email_id INTEGER, status TEXT, updated_at DATETIME);
                    CREATE TABLE operational_email_deliveries (id INTEGER PRIMARY KEY, operational_email_id INTEGER, attempted_at DATETIME);
                    CREATE TABLE operational_email_attachments (id INTEGER PRIMARY KEY, operational_email_id INTEGER);
                    CREATE TABLE regional_hazards (id INTEGER PRIMARY KEY, status TEXT, updated_at DATETIME);
                    CREATE TABLE regional_outages (id INTEGER PRIMARY KEY, detected_at DATETIME);
                    CREATE TABLE bgp_anomalies (id INTEGER PRIMARY KEY, detected_at DATETIME);
                    CREATE TABLE cve_items (id INTEGER PRIMARY KEY, date_added DATETIME);
                    CREATE TABLE cloud_outages (id INTEGER PRIMARY KEY, is_resolved INTEGER, updated_at DATETIME);
                    CREATE TABLE crime_incidents (id INTEGER PRIMARY KEY, timestamp DATETIME);
                    CREATE TABLE internal_risk_snapshots (id INTEGER PRIMARY KEY, timestamp DATETIME);
                    CREATE TABLE timeline_events (id INTEGER PRIMARY KEY, timestamp DATETIME);
                    CREATE TABLE elastic_events (id INTEGER PRIMARY KEY, timestamp DATETIME);
                    CREATE TABLE failed_login_attempts (id INTEGER PRIMARY KEY, attempted_at DATETIME);
                    CREATE TABLE user_sessions (id INTEGER PRIMARY KEY, user_id INTEGER, token TEXT, created_at DATETIME);
                    CREATE TABLE password_reset_tokens (id INTEGER PRIMARY KEY, expires_at DATETIME, used_at DATETIME, created_at DATETIME);
                    CREATE TABLE password_reset_requests (id INTEGER PRIMARY KEY, status TEXT, requested_at DATETIME);
                    CREATE TABLE email_change_requests (id INTEGER PRIMARY KEY, status TEXT, verification_expires_at DATETIME, requested_at DATETIME);
                    CREATE TABLE extracted_iocs (id INTEGER PRIMARY KEY, article_id INTEGER);
                    CREATE TABLE dashboard_metric_history (id INTEGER PRIMARY KEY, recorded_hour DATETIME);
                    """;
                await setup.ExecuteNonQueryAsync();
                await using var seed = connection.CreateCommand();
                seed.CommandText = """
                    INSERT INTO articles VALUES (1, 10, '2026-01-01 00:00:00', 0);
                    INSERT INTO articles VALUES (2, 90, '2026-01-01 00:00:00', 1);
                    INSERT INTO articles VALUES (3, 90, '2026-11-27 00:00:00', 0);
                    INSERT INTO password_reset_requests VALUES (1, 'pending_review', '2026-10-01 00:00:00');
                    INSERT INTO password_reset_requests VALUES (2, 'completed', '2026-08-01 00:00:00');
                    INSERT INTO email_change_requests VALUES (1, 'pending_verification', NULL, '2026-11-01 00:00:00');
                    INSERT INTO extracted_iocs VALUES (1, 999);
                    INSERT INTO user_sessions VALUES (1, 1, 'expired', '2026-11-26 11:59:59.000000');
                    INSERT INTO user_sessions VALUES (2, 1, 'current', '2026-11-27 01:00:00.000000');
                    INSERT INTO user_sessions VALUES (3, 1, 'undated', NULL);
                    INSERT INTO dashboard_metric_history VALUES (1, '2026-10-20 12:00:00.000000');
                    INSERT INTO dashboard_metric_history VALUES (2, '2026-11-24 12:00:00.000000');
                    INSERT INTO solarwinds_alerts VALUES (1, 'Down', '2026-01-01 00:00:00', NULL);
                    INSERT INTO solarwinds_alerts VALUES (2, 'Resolved', '2026-11-01 00:00:00', '2026-11-01 01:00:00');
                    INSERT INTO solarwinds_alerts VALUES (3, 'Resolved', '2026-11-01 00:00:00', '2026-11-25 00:00:00');
                    INSERT INTO solarwinds_alerts VALUES (4, 'Resolved', '2026-11-01 00:00:00', NULL);
                    INSERT INTO alert_trigger_daily VALUES (1, '2025-11-01 00:00:00.000000');
                    INSERT INTO alert_trigger_daily VALUES (2, '2026-09-01 00:00:00.000000');
                    INSERT INTO daily_briefings VALUES (1, '2026-11-16 00:00:00.000000');
                    INSERT INTO daily_briefings VALUES (2, '2026-11-18 00:00:00.000000');
                    INSERT INTO daily_threat_scores VALUES (1, '2026-10-27 00:00:00.000000');
                    INSERT INTO daily_threat_scores VALUES (2, '2026-10-29 00:00:00.000000');
                    INSERT INTO saved_reports VALUES (1, '2026-10-27 00:00:00.000000');
                    INSERT INTO saved_reports VALUES (2, '2026-11-26 00:00:00.000000');
                    INSERT INTO account_audit_events VALUES (1, '2026-10-27 00:00:00.000000');
                    INSERT INTO account_audit_events VALUES (2, '2026-11-26 00:00:00.000000');
                    INSERT INTO shift_logs VALUES (1, '2026-10-01 00:00:00.000000', 1);
                    INSERT INTO shift_logs VALUES (2, '2026-10-01 00:00:00.000000', 0);
                    INSERT INTO internal_risk_snapshots VALUES (1, '2026-10-27 00:00:00.000000');
                    INSERT INTO internal_risk_snapshots VALUES (2, '2026-10-29 00:00:00.000000');
                    INSERT INTO timeline_events VALUES (1, '2026-11-19 00:00:00.000000');
                    INSERT INTO timeline_events VALUES (2, '2026-11-21 00:00:00.000000');
                    -- 1: old sent, removed. 2: old sent parent of 3 (old sent) whose child 4 is recent: 2 and 3 stay.
                    -- 5: old but still scheduled, kept with its attachment; its old delivery ages out.
                    INSERT INTO operational_emails VALUES (1, NULL, 'sent', '2026-10-01 00:00:00.000000');
                    INSERT INTO operational_emails VALUES (2, NULL, 'sent', '2026-10-01 00:00:00.000000');
                    INSERT INTO operational_emails VALUES (3, 2, 'sent', '2026-10-01 00:00:00.000000');
                    INSERT INTO operational_emails VALUES (4, 3, 'sent', '2026-11-20 00:00:00.000000');
                    INSERT INTO operational_emails VALUES (5, NULL, 'active', '2026-09-01 00:00:00.000000');
                    INSERT INTO operational_email_deliveries VALUES (1, 1, '2026-11-26 00:00:00.000000');
                    INSERT INTO operational_email_deliveries VALUES (2, 5, '2026-09-01 00:00:00.000000');
                    INSERT INTO operational_email_deliveries VALUES (3, 5, '2026-11-26 00:00:00.000000');
                    INSERT INTO operational_email_attachments VALUES (1, 1);
                    INSERT INTO operational_email_attachments VALUES (2, 5);
                    """;
                await seed.ExecuteNonQueryAsync();
            }

            var store = new SqliteDangerZoneStore(connections);
            await store.RunDatabaseMaintenanceAsync(
                new DateTime(2026, 11, 27, 12, 0, 0, DateTimeKind.Utc), CancellationToken.None);

            var run = Assert.IsType<DatabaseMaintenanceRun>(new SqliteDangerZoneStore(connections).GetLastDatabaseMaintenanceRun());
            Assert.Equal("completed", run.Status);
            Assert.True(run.FinishedAt >= run.StartedAt);
            Assert.True(run.DatabaseBytesBefore > 0);
            Assert.Equal(1, run.RowsDeleted["extracted_iocs"]);
            Assert.DoesNotContain("keywords", run.RowsDeleted.Keys);
            Assert.Equal(2, await CountAsync(connections, "articles"));
            Assert.Equal("expired", await ScalarAsync(connections, "SELECT status FROM password_reset_requests WHERE id = 1"));
            Assert.Equal(0, await CountAsync(connections, "password_reset_requests WHERE status = 'completed'"));
            Assert.Equal(0, await CountAsync(connections, "extracted_iocs"));
            Assert.Equal("current", await ScalarAsync(connections, "SELECT group_concat(token) FROM user_sessions"));
            Assert.Equal(1, await CountAsync(connections, "dashboard_metric_history WHERE id = 2"));
            Assert.Equal(1, await CountAsync(connections, "dashboard_metric_history"));
            Assert.Equal("1,3", await ScalarAsync(connections, "SELECT group_concat(id) FROM solarwinds_alerts"));
            Assert.Equal(1, await CountAsync(connections, "alert_trigger_daily WHERE id = 2"));
            Assert.Equal(1, await CountAsync(connections, "alert_trigger_daily"));
            foreach (var table in new[] { "daily_briefings", "daily_threat_scores", "saved_reports", "account_audit_events", "shift_logs", "internal_risk_snapshots", "timeline_events" })
            {
                Assert.Equal("2", await ScalarAsync(connections, $"SELECT group_concat(id) FROM {table}"));
            }
            Assert.Equal("2,3,4,5", await ScalarAsync(connections, "SELECT group_concat(id) FROM operational_emails"));
            Assert.Equal("3", await ScalarAsync(connections, "SELECT group_concat(id) FROM operational_email_deliveries"));
            Assert.Equal("2", await ScalarAsync(connections, "SELECT group_concat(id) FROM operational_email_attachments"));
        }
        finally
        {
            File.Delete(databasePath);
            File.Delete(Path.Combine(Path.GetTempPath(), "database-maintenance-last-run.json"));
        }
    }

    [Fact]
    public async Task MaintenanceRunsAgainstTheMigratedSchema()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-maintenance-schema-{Guid.NewGuid():N}.sqlite");
        try
        {
            NocIfc.Infrastructure.Persistence.EntityFramework.DatabaseMigrator.Migrate(databasePath);
            Assert.True(NocIfc.Infrastructure.Persistence.EntityFramework.DatabaseMigrator.EnableIncrementalVacuum(databasePath));
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            var now = DateTime.UtcNow;
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var seed = connection.CreateCommand();
                // More old rows than one 1,000-row batch, with enough text to leave free pages behind for the vacuum.
                seed.CommandText = """
                    WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2500)
                    INSERT INTO timeline_events (timestamp, source, event_type, message, site_name)
                    SELECT $old, 'test', 'Alert', hex(randomblob(500)), 'Hut' FROM n;
                    INSERT INTO timeline_events (timestamp, source, event_type, message, site_name) VALUES
                        ($recent, 'test', 'Alert', 'keep', 'Hut'), ($recent, 'test', 'Alert', 'keep', 'Hut');
                    """;
                seed.Parameters.AddWithValue("$old", now.AddDays(-8).ToString("yyyy-MM-dd HH:mm:ss.ffffff", System.Globalization.CultureInfo.InvariantCulture));
                seed.Parameters.AddWithValue("$recent", now.AddDays(-1).ToString("yyyy-MM-dd HH:mm:ss.ffffff", System.Globalization.CultureInfo.InvariantCulture));
                await seed.ExecuteNonQueryAsync();
            }

            await new SqliteDangerZoneStore(connections).RunDatabaseMaintenanceAsync(now, CancellationToken.None);

            Assert.Equal(2, await CountAsync(connections, "timeline_events"));
            Assert.Equal("0", Convert.ToString(await ScalarObjectAsync(connections, "PRAGMA freelist_count"), System.Globalization.CultureInfo.InvariantCulture));
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    private static async Task<int> CountAsync(SqliteConnectionFactory connections, string tableOrClause)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT COUNT(*) FROM {tableOrClause}";
        return Convert.ToInt32(await command.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task<object?> ScalarObjectAsync(SqliteConnectionFactory connections, string query)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = query;
        return await command.ExecuteScalarAsync();
    }

    private static async Task<string?> ScalarAsync(SqliteConnectionFactory connections, string query)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = query;
        return (string?)await command.ExecuteScalarAsync();
    }
}
