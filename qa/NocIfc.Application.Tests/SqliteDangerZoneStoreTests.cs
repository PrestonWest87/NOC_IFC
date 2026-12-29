using NocIfc.Tests;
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
                        site_id INTEGER, off_duty_until DATETIME, created_at DATETIME, updated_at DATETIME, updated_by TEXT);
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
            await commands.ClearTablesAsync(["MonitoredLocation", "Article", "NotAllowed"], TestIdentity.User(1, "admin", "admin", [], [], []), CancellationToken.None);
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
                    CREATE TABLE articles (
                        id INTEGER PRIMARY KEY, score REAL, published_date DATETIME, is_pinned INTEGER,
                        score_status TEXT NOT NULL DEFAULT 'scored'
                    );
                    CREATE TABLE solarwinds_alerts (id INTEGER PRIMARY KEY, received_at DATETIME);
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
                    INSERT INTO articles (id,score,published_date,is_pinned) VALUES
                        (1, 10, '2026-01-01 00:00:00', 0),
                        (2, 90, '2026-01-01 00:00:00', 1),
                        (3, 90, '2026-11-27 00:00:00', 0);
                    INSERT INTO articles (id,score,published_date,is_pinned,score_status)
                        VALUES (4, 10, '2026-11-25 00:00:00', 0, 'legacy');
                    INSERT INTO articles (id,score,published_date,is_pinned,score_status) VALUES
                        (5, 49, '2026-11-23 00:00:00', 0, 'scored'),
                        (6, 50, '2026-11-23 00:00:00', 0, 'scored'),
                        (7, 20, '2026-11-23 00:00:00', 0, 'unscored');
                    INSERT INTO password_reset_requests VALUES (1, 'pending_review', '2026-10-01 00:00:00');
                    INSERT INTO password_reset_requests VALUES (2, 'completed', '2026-08-01 00:00:00');
                    INSERT INTO email_change_requests VALUES (1, 'pending_verification', NULL, '2026-11-01 00:00:00');
                    INSERT INTO extracted_iocs VALUES (1, 999);
                    INSERT INTO user_sessions VALUES (1, 1, 'expired', '2026-11-26 11:59:59.000000');
                    INSERT INTO user_sessions VALUES (2, 1, 'current', '2026-11-27 01:00:00.000000');
                    INSERT INTO user_sessions VALUES (3, 1, 'undated', NULL);
                    INSERT INTO dashboard_metric_history VALUES (1, '2026-10-20 12:00:00.000000');
                    INSERT INTO dashboard_metric_history VALUES (2, '2026-11-20 12:00:00.000000');
                    """;
                await seed.ExecuteNonQueryAsync();
            }

            await new SqliteDangerZoneStore(connections).RunDatabaseMaintenanceAsync(
                new DateTime(2026, 11, 27, 12, 0, 0, DateTimeKind.Utc), CancellationToken.None);

            Assert.Equal(5, await CountAsync(connections, "articles"));
            Assert.Equal(0L, await CountAsync(connections, "articles WHERE id = 5"));
            Assert.Equal(1L, await CountAsync(connections, "articles WHERE id = 6"));
            Assert.Equal(1L, await CountAsync(connections, "articles WHERE id = 7"));
            Assert.Equal("legacy", await ScalarAsync(connections, "SELECT score_status FROM articles WHERE id = 4"));
            Assert.Equal("expired", await ScalarAsync(connections, "SELECT status FROM password_reset_requests WHERE id = 1"));
            Assert.Equal(0, await CountAsync(connections, "password_reset_requests WHERE status = 'completed'"));
            Assert.Equal(0, await CountAsync(connections, "extracted_iocs"));
            Assert.Equal("current", await ScalarAsync(connections, "SELECT group_concat(token) FROM user_sessions"));
            Assert.Equal(1, await CountAsync(connections, "dashboard_metric_history WHERE id = 2"));
            Assert.Equal(1, await CountAsync(connections, "dashboard_metric_history"));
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

    private static async Task<string?> ScalarAsync(SqliteConnectionFactory connections, string query)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = query;
        return (string?)await command.ExecuteScalarAsync();
    }
}
