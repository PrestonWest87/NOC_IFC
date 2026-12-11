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

        var latest = await _store.GetPageAsync(null, 1, AuditLogFilter.All, CancellationToken.None);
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

        var older = await _store.GetPageAsync(latest.NextBeforeId, 1, AuditLogFilter.All, CancellationToken.None);
        Assert.Equal("Global Dashboards", Assert.Single(older.Events).EventType == "page_viewed"
            ? JsonDocument.Parse(older.Events[0].EventDetail).RootElement.GetProperty("page").GetString()
            : null);
        Assert.Null(older.NextBeforeId);
    }

    [Fact]
    public async Task FiltersByCategoryAndActor()
    {
        Execute("INSERT INTO users (id, username, account_type, is_active, created_at) VALUES (8, 'other', 'individual', 1, '2026-12-01 00:00:00.000000')");
        await _store.RecordPageViewAsync(7, new("Global Dashboards", "/", null, null, null), CancellationToken.None);
        foreach (var (actor, type) in new[] { (7, "resource_equipment_created"), (8, "operational_email_sent"), (7, "user_role_changed"), (7, "scheduler_setting_changed"), (8, "resourcex_lookalike") })
        {
            Execute($"INSERT INTO account_audit_events (actor_user_id, event_type, event_detail, created_at) VALUES ({actor}, '{type}', '{{}}', '2026-12-01 00:00:00.000000')");
        }

        async Task<string[]> Types(AuditLogFilter filter) =>
            (await _store.GetPageAsync(null, 50, filter, CancellationToken.None)).Events.Select(e => e.EventType).Order().ToArray();

        Assert.Equal(6, (await Types(AuditLogFilter.All)).Length);
        Assert.Equal(["resource_equipment_created"], await Types(new(["resources"], null)));
        // "_" is literal: resourcex_ is not a resource event, so it falls to Account with the user change.
        Assert.Equal(["resourcex_lookalike", "user_role_changed"], await Types(new([AuditLogFilter.AccountCategory], null)));
        Assert.Equal(["operational_email_sent", "scheduler_setting_changed"], await Types(new(["email", "settings"], null)));
        Assert.Equal(["page_viewed", "resource_equipment_created", "scheduler_setting_changed", "user_role_changed"], await Types(new([], 7)));
        Assert.Equal(["operational_email_sent"], await Types(new(["email", "page_views"], 8)));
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
