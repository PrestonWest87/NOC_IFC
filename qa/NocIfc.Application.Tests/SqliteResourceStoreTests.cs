using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Features.Resources;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

// Runs against a freshly migrated database so the real CHECK constraints and foreign keys apply.
public sealed class SqliteResourceStoreTests : IDisposable
{
    private static readonly AuthenticatedUser Admin = new(1, "admin", "admin", [], [], []);
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"nocifc-resources-{Guid.NewGuid():N}.db");
    private readonly SqliteConnectionFactory _connections;
    private readonly SqliteFacilityDirectoryStore _facilities;
    private readonly ResourceCommands _resources;

    public SqliteResourceStoreTests()
    {
        DatabaseMigrator.Migrate(_path);
        _connections = new SqliteConnectionFactory($"sqlite:///{_path}");
        _facilities = new SqliteFacilityDirectoryStore(_connections);
        _resources = new ResourceCommands(new SqliteResourceStore(_connections));
        Execute("INSERT INTO users (id, username, account_type, is_active, created_at) VALUES (1, 'admin', 'individual', 1, '2026-12-01 00:00:00.000000')");
    }

    public void Dispose() => File.Delete(_path);

    [Fact]
    public async Task EquipmentHeldByATechFollowsTheTechsSite()
    {
        var siteA = await AddSiteAsync("Site A");
        var tech = await _resources.CreatePersonnelAsync(new("Pat Tech", "501-555-0101", "AVAILABLE", null, null), Admin, CancellationToken.None);
        var equipment = await _resources.CreateEquipmentAsync(
            new("Gen 1", "MOBILE_GENERATOR", "DEPLOYED", "With Pat", "TECH", null, tech.Id, null), Admin, CancellationToken.None);
        Assert.Equal(("CAMPUS", (int?)null), (equipment.TechSiteKind, equipment.TechSiteId));
        Assert.Equal("admin", equipment.UpdatedBy);

        await _resources.UpdatePersonnelAsync(tech.Id, new("Pat Tech", "501-555-0101", "EN_ROUTE", "SITE", siteA), Admin, CancellationToken.None);

        var moved = Assert.Single(await _resources.GetEquipmentAsync(CancellationToken.None));
        Assert.Equal(("SITE", siteA, "Site A"), (moved.TechSiteKind, moved.TechSiteId!.Value, moved.TechSiteName));
        Assert.Null(moved.SiteId);
    }

    [Fact]
    public async Task WritesAreAuditedWithBeforeAndAfterValues()
    {
        var created = await _resources.CreateEquipmentAsync(
            new("Gen 1", "STATIC_GENERATOR", "READY", "Installed", null, null, null, null), Admin, CancellationToken.None);
        await _resources.UpdateEquipmentAsync(created.Id,
            new("Gen 1", "STATIC_GENERATOR", "MAINTENANCE", "Oil change", "OFFSITE", null, null, "Acme Power"), Admin, CancellationToken.None);
        await _resources.DeleteEquipmentAsync(created.Id, Admin, CancellationToken.None);

        var events = ReadAudit();
        Assert.Equal(["resource_equipment_created", "resource_equipment_updated", "resource_equipment_deleted"],
            events.Select(item => item.Type));
        Assert.All(events, item => Assert.Equal(1L, item.Actor));
        using var update = JsonDocument.Parse(events[1].Detail);
        Assert.Equal("equipment", update.RootElement.GetProperty("resource").GetString());
        Assert.Equal("READY", update.RootElement.GetProperty("before").GetProperty("status").GetString());
        Assert.Equal("Acme Power", update.RootElement.GetProperty("after").GetProperty("offsite_custodian").GetString());
        using var delete = JsonDocument.Parse(events[2].Detail);
        Assert.Equal(JsonValueKind.Null, delete.RootElement.GetProperty("after").ValueKind);
    }

    [Fact]
    public async Task DeletingATechWhoHoldsEquipmentIsRefused()
    {
        var tech = await _resources.CreatePersonnelAsync(new("Pat Tech", "x", "AVAILABLE", null, null), Admin, CancellationToken.None);
        var equipment = await _resources.CreateEquipmentAsync(
            new("Gen 1", "MOBILE_GENERATOR", "READY", "Loaded", "TECH", null, tech.Id, null), Admin, CancellationToken.None);

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _resources.DeletePersonnelAsync(tech.Id, Admin, CancellationToken.None));
        Assert.Contains("Gen 1", error.Message, StringComparison.Ordinal);
        Assert.Single(await _resources.GetPersonnelAsync(CancellationToken.None));

        await _resources.UpdateEquipmentAsync(equipment.Id,
            new("Gen 1", "MOBILE_GENERATOR", "READY", "Back home", null, null, null, null), Admin, CancellationToken.None);
        await _resources.DeletePersonnelAsync(tech.Id, Admin, CancellationToken.None);
        Assert.Empty(await _resources.GetPersonnelAsync(CancellationToken.None));
    }

    [Fact]
    public async Task UnknownTargetsAndMissingRecordsAreRejected()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => _resources.CreateEquipmentAsync(
            new("Gen", "MOBILE_GENERATOR", "READY", "x", "SITE", 999, null, null), Admin, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => _resources.CreateEquipmentAsync(
            new("Gen", "MOBILE_GENERATOR", "READY", "x", "TECH", null, 999, null), Admin, CancellationToken.None));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => _resources.UpdateEquipmentAsync(
            999, new("Gen", "MOBILE_GENERATOR", "READY", "x", null, null, null, null), Admin, CancellationToken.None));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => _resources.DeletePersonnelAsync(999, Admin, CancellationToken.None));
        Assert.Empty(ReadAudit());
    }

    [Theory]
    [InlineData("'MAINTENANCE', 'SITE', 1, NULL, NULL")]
    [InlineData("'DEPLOYED', 'CAMPUS', NULL, NULL, NULL")]
    [InlineData("'READY', 'SITE', NULL, NULL, NULL")]
    [InlineData("'READY', 'CAMPUS', 1, NULL, NULL")]
    [InlineData("'READY', 'OFFSITE', NULL, NULL, NULL")]
    [InlineData("'BROKEN', 'CAMPUS', NULL, NULL, NULL")]
    public async Task CheckConstraintsBackUpTheRules(string values)
    {
        await AddSiteAsync("Site A");
        var error = Assert.Throws<SqliteException>(() => Execute($"""
            INSERT INTO equipment (name, category, status, location_kind, site_id, tech_id, offsite_custodian,
                status_description, created_at, updated_at)
            SELECT 'Gen', 'MOBILE_GENERATOR', {values}, 'x', '2026-12-01', '2026-12-01'
            """));
        Assert.Contains("CHECK constraint failed", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ReplaceImportKeepsSiteIdsAndRefusesToRemoveReferencedSites()
    {
        var siteA = await AddSiteAsync("Site A");
        var siteB = await AddSiteAsync("Site B");
        var siteC = await AddSiteAsync("Site C");
        Execute($"UPDATE monitored_locations SET under_maintenance = 1 WHERE id = {siteA}");
        await _facilities.ReplaceSiteContactsAsync(siteA, [new("Desk", null, "desk@example.com")], CancellationToken.None);
        await _facilities.ReplaceSiteContactsAsync(siteC, [new("Gone", null, "gone@example.com")], CancellationToken.None);
        await _resources.CreateEquipmentAsync(
            new("Gen 1", "MOBILE_GENERATOR", "DEPLOYED", "Running", "SITE", siteB, null, null), Admin, CancellationToken.None);

        // Removing Site B (referenced) is refused and nothing changes.
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => _facilities.ImportLocationsAsync(
            [new("Site A", 35, -92, "NOC", null, null, null)], "replace", CancellationToken.None));
        Assert.Contains("Site B", refused.Message, StringComparison.Ordinal);
        Assert.Equal(3, (await _facilities.GetLocationsAsync(CancellationToken.None)).Count);

        // Removing only Site C works; A and B keep their IDs, A keeps its contacts and maintenance state.
        var count = await _facilities.ImportLocationsAsync(
        [
            new("Site A", 35, -92, "NOC", null, "North", null),
            new("Site B", 36, -91, null, null, null, null),
            new("Site D", 37, -90, null, null, null, null),
            new("No coordinates", null, -90, null, null, null, null),
        ], "replace", CancellationToken.None);

        Assert.Equal(3, count);
        var sites = (await _facilities.GetLocationsAsync(CancellationToken.None)).ToDictionary(site => site.Name!);
        Assert.Equal(["Site A", "Site B", "Site D"], sites.Keys.Order());
        Assert.Equal((siteA, siteB), (sites["Site A"].Id, sites["Site B"].Id));
        Assert.Equal(("North", (double?)35, true), (sites["Site A"].District, sites["Site A"].Latitude, sites["Site A"].UnderMaintenance));
        Assert.Equal("Desk", Assert.Single(await _facilities.GetSiteContactsAsync(siteA, CancellationToken.None) ?? []).Name);
        Assert.Equal(0L, Scalar("SELECT COUNT(*) FROM monitored_location_contacts WHERE name = 'Gone'"));
        Assert.Equal("Site B", Assert.Single(await _resources.GetEquipmentAsync(CancellationToken.None)).SiteName);
    }

    [Fact]
    public async Task DangerZoneRefusesToClearSitesThatPersonnelReference()
    {
        var site = await AddSiteAsync("Site A");
        var tech = await _resources.CreatePersonnelAsync(new("Pat", "x", "ON_SITE", "SITE", site), Admin, CancellationToken.None);
        var dangerZone = new SqliteDangerZoneStore(_connections);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            dangerZone.ClearTablesAsync(["monitored_locations"], CancellationToken.None));
        Assert.Single(await _facilities.GetLocationsAsync(CancellationToken.None));

        await _resources.UpdatePersonnelAsync(tech.Id, new("Pat", "x", "AVAILABLE", null, null), Admin, CancellationToken.None);
        await dangerZone.ClearTablesAsync(["monitored_locations"], CancellationToken.None);
        Assert.Empty(await _facilities.GetLocationsAsync(CancellationToken.None));
    }

    [Fact]
    public async Task ForeignKeysAreEnforcedOnRawConnections()
    {
        await AddSiteAsync("Site A");
        var error = Assert.Throws<SqliteException>(() => Execute("""
            INSERT INTO personnel (name, contact, status, site_kind, site_id, created_at, updated_at)
            VALUES ('x', 'y', 'AVAILABLE', 'SITE', 4242, '2026-12-01', '2026-12-01')
            """));
        Assert.Contains("FOREIGN KEY constraint failed", error.Message, StringComparison.Ordinal);
    }

    private async Task<int> AddSiteAsync(string name)
    {
        await _facilities.ImportLocationsAsync([new(name, 34, -92, "NOC", null, null, null)], "add", CancellationToken.None);
        return (await _facilities.GetLocationsAsync(CancellationToken.None)).Single(site => site.Name == name).Id;
    }

    private List<(string Type, long? Actor, string Detail)> ReadAudit()
    {
        using var connection = _connections.Create();
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT event_type, actor_user_id, event_detail FROM account_audit_events ORDER BY id";
        using var reader = command.ExecuteReader();
        var rows = new List<(string, long?, string)>();
        while (reader.Read()) rows.Add((reader.GetString(0), reader.IsDBNull(1) ? null : reader.GetInt64(1), reader.GetString(2)));
        return rows;
    }

    private void Execute(string sql)
    {
        using var connection = _connections.Create();
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private object? Scalar(string sql)
    {
        using var connection = _connections.Create();
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }
}
