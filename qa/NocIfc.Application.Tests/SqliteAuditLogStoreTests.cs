using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteAuditLogStoreTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"nocifc-audit-{Guid.NewGuid():N}.sqlite");
    private readonly SqliteConnectionFactory _connections;
    private readonly SqliteAuditLogStore _store;

    public SqliteAuditLogStoreTests()
    {
        DatabaseMigrator.Migrate(_path);
        _connections = new SqliteConnectionFactory($"sqlite:///{_path}");
        _store = new SqliteAuditLogStore(_connections);
        Execute("INSERT INTO users (id, username, account_type, is_active, created_at) VALUES (7, 'operator', 'individual', 1, '2026-12-01 00:00:00.000000')");
    }

    public void Dispose() => File.Delete(_path);

    [Fact]
    public async Task RecordsVisitsAndPaginatesAllAuditEventsNewestFirst()
    {
        await _store.RecordPageViewAsync(7, new("Global Dashboards", "/", "operational", "Operational", null), CancellationToken.None);
        await _store.RecordPageViewAsync(7, new("Threat Telemetry", "/threat-telemetry", "kev", "CISA KEV", "Tab: Threat Telemetry -> CISA KEV"), CancellationToken.None);

        var latest = await _store.GetPageAsync(null, 1, CancellationToken.None);
        var newest = Assert.Single(latest.Events);
        Assert.Equal("page_viewed", newest.EventType);
        Assert.Equal("operator", newest.ActorUsername);
        Assert.NotEqual(DateTimeKind.Unspecified, newest.CreatedAtUtc.Kind);
        Assert.NotNull(latest.NextBeforeId);
        using (var detail = JsonDocument.Parse(newest.EventDetail))
        {
            Assert.Equal("Threat Telemetry", detail.RootElement.GetProperty("page").GetString());
            Assert.Equal("CISA KEV", detail.RootElement.GetProperty("tab_label").GetString());
        }

        var older = await _store.GetPageAsync(latest.NextBeforeId, 1, CancellationToken.None);
        Assert.Equal("Global Dashboards", Assert.Single(older.Events).EventType == "page_viewed"
            ? JsonDocument.Parse(older.Events[0].EventDetail).RootElement.GetProperty("page").GetString()
            : null);
        Assert.Null(older.NextBeforeId);
    }

    private void Execute(string sql)
    {
        using var connection = _connections.Create();
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }
}
