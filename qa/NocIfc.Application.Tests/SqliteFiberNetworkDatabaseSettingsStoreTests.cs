using Microsoft.Data.Sqlite;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteFiberNetworkDatabaseSettingsStoreTests
{
    [Fact]
    public async Task PersistsConnectionAndTableMappingsWithoutReturningOrAuditingPassword()
    {
        var (path, connections) = await CreateDatabaseAsync();
        try
        {
            var store = new SqliteFiberNetworkDatabaseSettingsStore(connections);
            const string connectionJson = "{\"serverName\":\"sql01.example\",\"ipAddress\":\"10.20.30.40\",\"instanceName\":\"FIBER\",\"username\":\"ifc_reader\"}";
            await store.SaveConnectionAsync(connectionJson, "private-password", clearPassword: false, "operator", 17, CancellationToken.None);
            await store.SaveTablesAsync("[]", "operator", 17, CancellationToken.None);

            var view = await store.GetAsync(CancellationToken.None);
            Assert.Equal(connectionJson, view.ConnectionJson);
            Assert.Equal("[]", view.TablesJson);
            Assert.True(view.PasswordConfigured);
            Assert.Equal("private-password", await store.GetPasswordForProviderAsync(CancellationToken.None));

            await using var connection = connections.Create();
            await connection.OpenAsync();
            await using var audit = connection.CreateCommand();
            audit.CommandText = "SELECT event_type, event_detail FROM account_audit_events ORDER BY id";
            await using var reader = await audit.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.Equal("fiber_network_database_connection_updated", reader.GetString(0));
            Assert.Contains("fiber_network_database_config_json", reader.GetString(1), StringComparison.Ordinal);
            Assert.Contains("fiber_network_database_password", reader.GetString(1), StringComparison.Ordinal);
            Assert.DoesNotContain("private-password", reader.GetString(1), StringComparison.Ordinal);
            Assert.True(await reader.ReadAsync());
            Assert.Equal("fiber_network_database_tables_updated", reader.GetString(0));
            Assert.DoesNotContain("private-password", reader.GetString(1), StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task OmittedPasswordIsRetainedAndExplicitClearRemovesIt()
    {
        var (path, connections) = await CreateDatabaseAsync();
        try
        {
            var store = new SqliteFiberNetworkDatabaseSettingsStore(connections);
            await store.SaveConnectionAsync("{\"username\":\"ifc_reader\"}", "private-password", false, "operator", 17, CancellationToken.None);
            await store.SaveConnectionAsync("{\"username\":\"ifc_reader\"}", null, false, "operator", 17, CancellationToken.None);
            Assert.Equal("private-password", await store.GetPasswordForProviderAsync(CancellationToken.None));

            await store.SaveConnectionAsync("{\"username\":\"ifc_reader\"}", null, true, "operator", 17, CancellationToken.None);
            Assert.Null(await store.GetPasswordForProviderAsync(CancellationToken.None));
            Assert.False((await store.GetAsync(CancellationToken.None)).PasswordConfigured);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static async Task<(string Path, SqliteConnectionFactory Connections)> CreateDatabaseAsync()
    {
        var path = Path.Combine(Path.GetTempPath(), $"nocifc-db-settings-{Guid.NewGuid():N}.sqlite");
        using (File.Create(path)) { }
        var connections = new SqliteConnectionFactory($"sqlite:///{path}");
        await using var connection = connections.Create();
        await connection.OpenAsync();
        await using var setup = connection.CreateCommand();
        setup.CommandText = """
            CREATE TABLE system_config (
                id INTEGER PRIMARY KEY,
                fiber_network_database_config_json TEXT,
                fiber_network_database_password TEXT,
                fiber_network_database_tables_json TEXT,
                updated_at_utc DATETIME,
                updated_by VARCHAR
            );
            INSERT INTO system_config (id) VALUES (1);
            CREATE TABLE account_audit_events (
                id INTEGER PRIMARY KEY,
                actor_user_id INTEGER,
                subject_user_id INTEGER,
                event_type TEXT NOT NULL,
                event_detail TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """;
        await setup.ExecuteNonQueryAsync();
        return (path, connections);
    }
}
