using NocIfc.Application.Features.Settings;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteOperationalIntegrationSettingsStoreTests
{
    [Fact]
    public async Task MergesEnvironmentAndDatabaseNotificationValues()
    {
        var (databasePath, connections) = await CreateDatabaseAsync();
        try
        {
            var environment = EnvironmentSettings();
            var store = new SqliteOperationalIntegrationSettingsStore(connections, environment);
            var settings = await store.GetAsync(CancellationToken.None);

            Assert.Equal("environment-risk@example.com", settings.RiskAlertRecipients);
            Assert.Equal("database-ticket@example.com", settings.RemedyforceTicketEmail);
            Assert.Equal("", settings.CrimeAlertSms);
            Assert.Equal("environment-crime@example.com", settings.CrimeAlertEmail);
            Assert.Equal("environment", settings.Sources["risk_alert_recipients"]);
            Assert.Equal("database", settings.Sources["remedyforce_ticket_email"]);
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    [Fact]
    public async Task SavesExplicitEnvironmentResetAndAuditsFieldNamesWithoutValues()
    {
        var (databasePath, connections) = await CreateDatabaseAsync();
        try
        {
            var store = new SqliteOperationalIntegrationSettingsStore(connections, EnvironmentSettings());
            var update = new OperationalIntegrationSettingsUpdate(
                null, null, null, null, null, null, null, null,
                new HashSet<string>(["remedyforce_ticket_email"], StringComparer.Ordinal));
            await store.SaveAsync(update, 17, CancellationToken.None);

            var effective = await store.GetAsync(CancellationToken.None);
            Assert.Equal("environment-ticket@example.com", effective.RemedyforceTicketEmail);
            Assert.Equal("environment", effective.Sources["remedyforce_ticket_email"]);

            await using var connection = connections.Create();
            await connection.OpenAsync();
            await using var audit = connection.CreateCommand();
            audit.CommandText = "SELECT actor_user_id, event_type, event_detail FROM account_audit_events";
            await using var reader = await audit.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.Equal(17, reader.GetInt32(0));
            Assert.Equal("operational_settings_changed", reader.GetString(1));
            var details = reader.GetString(2);
            Assert.Contains("remedyforce_ticket_email", details, StringComparison.Ordinal);
            Assert.DoesNotContain("environment-ticket@example.com", details, StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    private static IntegrationEnvironmentSettings EnvironmentSettings() => new(
        "environment-risk@example.com",
        "environment-ticket@example.com",
        "environment-noc@example.com",
        "environment-onpage@example.com",
        "environment-itnetwork@example.com",
        "environment-sms@example.com",
        "environment-crime@example.com",
        "");

    private static async Task<(string DatabasePath, SqliteConnectionFactory Connections)> CreateDatabaseAsync()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-integrations-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
        await using var connection = connections.Create();
        await connection.OpenAsync();
        await using var setup = connection.CreateCommand();
        setup.CommandText = """
            CREATE TABLE system_config (
                id INTEGER PRIMARY KEY,
                llm_provider TEXT NOT NULL,
                public_app_url TEXT,
                tech_stack TEXT,
                monitored_asns TEXT,
                failed_login_alert_enabled INTEGER NOT NULL,
                failed_login_alert_recipients TEXT NOT NULL,
                failed_login_alert_threshold INTEGER NOT NULL,
                failed_login_alert_window_minutes INTEGER NOT NULL,
                permission_catalog_version INTEGER NOT NULL,
                scheduler_revision INTEGER NOT NULL,
                scheduler_applied_revision INTEGER NOT NULL,
                risk_alert_recipients TEXT,
                remedyforce_ticket_email TEXT,
                noc_notify_email TEXT,
                noc_onpage_email TEXT,
                itnetwork_onpage_email TEXT,
                crime_alert_sms TEXT,
                crime_alert_email TEXT,
                sap_status_feed_url TEXT
            );
            INSERT INTO system_config (
                llm_provider,
                failed_login_alert_enabled, failed_login_alert_recipients,
                failed_login_alert_threshold, failed_login_alert_window_minutes,
                permission_catalog_version, scheduler_revision, scheduler_applied_revision,
                remedyforce_ticket_email, crime_alert_sms
            ) VALUES (
                'openai_compatible', 0, '', 5, 5, 0, 0, 0,
                'database-ticket@example.com', ''
            );
            CREATE TABLE account_audit_events (
                id INTEGER PRIMARY KEY, actor_user_id INTEGER, subject_user_id INTEGER,
                event_type TEXT NOT NULL, event_detail TEXT NOT NULL, created_at TEXT NOT NULL
            );
            """;
        await setup.ExecuteNonQueryAsync();
        return (databasePath, connections);
    }
}
