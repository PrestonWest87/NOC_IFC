using Microsoft.Data.Sqlite;
using NocIfc.Application.Features.Settings;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteGisLinkSettingsStoreTests
{
    [Fact]
    public async Task ReadsLinkSettingsAndKeepsCredentialOnProviderOnlyRead()
    {
        var (path, connections) = await CreateDatabaseAsync("[{\"id\":\"splice\"}]", "{\"password\":\"private-secret\"}");
        try
        {
            var store = new SqliteOperationalIntegrationSettingsStore(connections, EnvironmentSettings());

            var links = await store.GetGisLinkSettingsAsync(CancellationToken.None);
            var credential = await store.GetGisCredentialJsonAsync(CancellationToken.None);

            Assert.Equal("[{\"id\":\"splice\"}]", links.LinksJson);
            Assert.True(links.SharedCredentialConfigured);
            Assert.Equal("{\"password\":\"private-secret\"}", credential);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task SavesLinksAtomicallyRetainsOmittedCredentialAndClearsOnlyOnExplicitNull()
    {
        var (path, connections) = await CreateDatabaseAsync("[]", "{\"password\":\"private-secret\"}");
        try
        {
            var store = new SqliteOperationalIntegrationSettingsStore(connections, EnvironmentSettings());
            await store.SaveGisLinkSettingsAsync("[{\"id\":\"cable\"}]", null, false, "operator", 17, CancellationToken.None);

            var afterOmittedCredential = await store.GetGisLinkSettingsAsync(CancellationToken.None);
            Assert.Equal("[{\"id\":\"cable\"}]", afterOmittedCredential.LinksJson);
            Assert.True(afterOmittedCredential.SharedCredentialConfigured);
            Assert.Equal("{\"password\":\"private-secret\"}", await store.GetGisCredentialJsonAsync(CancellationToken.None));

            await store.SaveGisLinkSettingsAsync("[]", null, true, "operator", 17, CancellationToken.None);
            var afterExplicitClear = await store.GetGisLinkSettingsAsync(CancellationToken.None);
            Assert.Equal("[]", afterExplicitClear.LinksJson);
            Assert.False(afterExplicitClear.SharedCredentialConfigured);
            Assert.Null(await store.GetGisCredentialJsonAsync(CancellationToken.None));

            await using var connection = connections.Create();
            await connection.OpenAsync();
            await using var read = connection.CreateCommand();
            read.CommandText = "SELECT updated_at_utc, updated_by FROM system_config WHERE id = 1";
            await using var reader = await read.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.False(reader.IsDBNull(0));
            Assert.Equal("operator", reader.GetString(1));
            await reader.CloseAsync();

            await using var audit = connection.CreateCommand();
            audit.CommandText = "SELECT actor_user_id, event_type, event_detail FROM account_audit_events ORDER BY id";
            await using var auditReader = await audit.ExecuteReaderAsync();
            Assert.True(await auditReader.ReadAsync());
            Assert.Equal(17, auditReader.GetInt32(0));
            Assert.Equal("gis_links_updated", auditReader.GetString(1));
            var detail = auditReader.GetString(2);
            Assert.Contains("gis_links_json", detail, StringComparison.Ordinal);
            Assert.DoesNotContain("gis_credential_json", detail, StringComparison.Ordinal);
            Assert.DoesNotContain("private-secret", detail, StringComparison.Ordinal);
            Assert.True(await auditReader.ReadAsync());
            var clearDetail = auditReader.GetString(2);
            Assert.Contains("gis_links_json", clearDetail, StringComparison.Ordinal);
            Assert.Contains("gis_credential_json", clearDetail, StringComparison.Ordinal);
            Assert.DoesNotContain("private-secret", clearDetail, StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static IntegrationEnvironmentSettings EnvironmentSettings() => new(
        "", "", "", "", "", "", "", true, "", 15, 500, null, null, "");

    private static async Task<(string Path, SqliteConnectionFactory Connections)> CreateDatabaseAsync(
        string linksJson,
        string credentialJson)
    {
        var path = Path.Combine(Path.GetTempPath(), $"nocifc-gis-settings-{Guid.NewGuid():N}.sqlite");
        using (File.Create(path)) { }
        var connections = new SqliteConnectionFactory($"sqlite:///{path}");
        await using var connection = connections.Create();
        await connection.OpenAsync();
        await using var setup = connection.CreateCommand();
        setup.CommandText = """
            CREATE TABLE system_config (
                id INTEGER PRIMARY KEY,
                gis_links_json TEXT,
                gis_credential_json TEXT,
                updated_at_utc DATETIME,
                updated_by VARCHAR
            );
            INSERT INTO system_config (id, gis_links_json, gis_credential_json)
                VALUES (1, $links, $credential);
            CREATE TABLE account_audit_events (
                id INTEGER PRIMARY KEY,
                actor_user_id INTEGER,
                subject_user_id INTEGER,
                event_type TEXT NOT NULL,
                event_detail TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """;
        setup.Parameters.AddWithValue("$links", linksJson);
        setup.Parameters.AddWithValue("$credential", credentialJson);
        await setup.ExecuteNonQueryAsync();
        return (path, connections);
    }
}
