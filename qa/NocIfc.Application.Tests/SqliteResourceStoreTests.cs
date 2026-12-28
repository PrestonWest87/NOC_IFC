using NocIfc.Tests;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Features.Resources;
using NocIfc.Domain.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

// Runs against a freshly migrated database so the real CHECK constraints and foreign keys apply.
public sealed class SqliteResourceStoreTests : IDisposable
{
    private static readonly AuthenticatedUser Admin = TestIdentity.User(1, "admin", "admin", [], [], []);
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
        using var context = NocIfcDbContext.Create(_path);
        context.SystemConfigs.Add(new NocIfc.Infrastructure.Persistence.EntityFramework.Entities.SystemConfig());
        context.SaveChanges();
    }

    public void Dispose() => File.Delete(_path);

    [Fact]
    public async Task EquipmentHeldByATechFollowsTheTechsSiteAndSoDoesTheSiteStatusItImplies()
    {
        var siteA = await AddSiteAsync("Site A", "Fiber Hut");
        var siteB = await AddSiteAsync("Site B", "Fiber Hut");
        var tech = await _resources.CreatePersonnelAsync(new("Pat Tech", null, "501-555-0101", "AVAILABLE", null, null), Admin, CancellationToken.None);
        var equipment = await _resources.CreateEquipmentAsync(
            new("Gen 1", "MOBILE_GENERATOR", "DEPLOYED", "With Pat", "TECH", null, tech.Id, null), Admin, CancellationToken.None);
        var failed = await _resources.CreateEquipmentAsync(
            new("Failed generator", "MOBILE_GENERATOR", "FAILED", "Failed", "TECH", null, tech.Id, null), Admin, CancellationToken.None);
        Assert.Equal(("CAMPUS", (int?)null), (equipment.TechSiteKind, equipment.TechSiteId));
        Assert.Equal("admin", equipment.UpdatedBy);

        await _resources.UpdatePersonnelAsync(tech.Id, new("Pat Tech", null, "501-555-0101", "EN_ROUTE", "SITE", siteA), Admin, CancellationToken.None);

        var moved = (await _resources.GetEquipmentAsync(CancellationToken.None)).Single(item => item.Id == equipment.Id);
        Assert.Equal(("SITE", siteA, "Site A"), (moved.TechSiteKind, moved.TechSiteId!.Value, moved.TechSiteName));
        Assert.Null(moved.SiteId);
        Assert.Equal("DEGRADED", (await _resources.GetSitesAsync(Admin, CancellationToken.None)).Single(site => site.Id == siteA).Status);

        await _resources.UpdatePersonnelAsync(tech.Id, new("Pat Tech", null, "501-555-0101", "AVAILABLE", "SITE", siteB), Admin, CancellationToken.None);

        var allEquipment = await _resources.GetEquipmentAsync(CancellationToken.None);
        var failedAtTech = allEquipment.Single(item => item.Id == failed.Id);
        Assert.Equal(("SITE", siteB), (failedAtTech.TechSiteKind, failedAtTech.TechSiteId!.Value));
        var sites = await _resources.GetSitesAsync(Admin, CancellationToken.None);
        Assert.Equal("GOOD", sites.Single(site => site.Id == siteA).Status);
        Assert.Equal("DEGRADED", sites.Single(site => site.Id == siteB).Status);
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
    public async Task OffDutyEndIsPreservedBySameStatusAssignmentsAndExpiresToAvailableWithAudit()
    {
        var futureUtc = DateTime.UtcNow.AddHours(1);
        futureUtc = new DateTime(futureUtc.Ticks / TimeSpan.TicksPerMinute * TimeSpan.TicksPerMinute, DateTimeKind.Utc);
        var centralLocal = DateTime.SpecifyKind(
            TimeZoneInfo.ConvertTimeFromUtc(futureUtc, TimeZoneInfo.FindSystemTimeZoneById("America/Chicago")),
            DateTimeKind.Unspecified);
        var tech = await _resources.CreatePersonnelAsync(
            new("Pat Tech", null, "501-555-0101", "OFF_DUTY", null, null, centralLocal),
            Admin,
            CancellationToken.None);
        Assert.Equal(futureUtc, tech.OffDutyUntilUtc);

        var assigned = await _resources.AssignPersonnelAsync(
            tech.Id, new("OFF_DUTY", "CAMPUS", null), Admin, CancellationToken.None);
        Assert.Equal(futureUtc, assigned.OffDutyUntilUtc);
        Assert.Equal(0, await _resources.ExpireOffDutyPersonnelAsync(futureUtc.AddSeconds(-1), CancellationToken.None));

        Assert.Equal(1, await _resources.ExpireOffDutyPersonnelAsync(futureUtc, CancellationToken.None));
        var expired = Assert.Single(await _resources.GetPersonnelAsync(CancellationToken.None));
        Assert.Equal("AVAILABLE", expired.Status);
        Assert.Null(expired.OffDutyUntilUtc);
        Assert.Equal("System (Off-duty End Reached)", expired.UpdatedBy);
        Assert.Equal(0, await _resources.ExpireOffDutyPersonnelAsync(futureUtc, CancellationToken.None));

        var audit = Assert.Single(ReadAudit(), item => item.Type == "resource_personnel_off_duty_expired");
        Assert.Null(audit.Actor);
        using var detail = JsonDocument.Parse(audit.Detail);
        Assert.Equal("OFF_DUTY", detail.RootElement.GetProperty("before").GetProperty("status").GetString());
        Assert.Equal("AVAILABLE", detail.RootElement.GetProperty("after").GetProperty("status").GetString());
        Assert.Equal("The scheduled OFF_DUTY end time was reached.", detail.RootElement.GetProperty("reason").GetString());
    }

    [Fact]
    public async Task DeletingATechReturnsTheirEquipmentToHomeBase()
    {
        var tech = await _resources.CreatePersonnelAsync(new("Pat Tech", null, "501-555-0101", "AVAILABLE", null, null), Admin, CancellationToken.None);
        await _resources.CreateEquipmentAsync(
            new("Gen 1", "MOBILE_GENERATOR", "DEPLOYED", "Running at a site", "TECH", null, tech.Id, null), Admin, CancellationToken.None);
        await _resources.CreateEquipmentAsync(
            new("Gen 2", "MOBILE_GENERATOR", "READY", "Fueled", "TECH", null, tech.Id, null), Admin, CancellationToken.None);

        await _resources.DeletePersonnelAsync(tech.Id, Admin, CancellationToken.None);

        Assert.Empty(await _resources.GetPersonnelAsync(CancellationToken.None));
        var items = await _resources.GetEquipmentAsync(CancellationToken.None);
        Assert.All(items, item => Assert.Equal(("CAMPUS", (int?)null), (item.LocationKind, item.TechId)));
        // DEPLOYED is not allowed at home base, so it goes into MAINTENANCE with an explanation; READY stays as it was.
        Assert.Equal("MAINTENANCE", items[0].Status);
        Assert.Contains("Pat Tech was deleted", items[0].StatusDescription, StringComparison.Ordinal);
        Assert.Equal(("READY", "Fueled"), (items[1].Status, items[1].StatusDescription));
        var returned = ReadAudit().Where(item => item.Type == "resource_equipment_returned").ToArray();
        Assert.Equal(2, returned.Length);
        using var detail = JsonDocument.Parse(returned[0].Detail);
        Assert.Equal("Pat Tech was deleted", detail.RootElement.GetProperty("reason").GetString());
        Assert.Equal("TECH", detail.RootElement.GetProperty("before").GetProperty("location_kind").GetString());
    }

    [Fact]
    public async Task PermanentInstallsAreSiteOnlyAndCanBeServicedInPlace()
    {
        var site = await AddSiteAsync("Site A");
        var installed = await _resources.CreateEquipmentAsync(
            new("Static 1", "STATIC_GENERATOR", "MAINTENANCE", "Annual service", "SITE", site, null, null, true), Admin, CancellationToken.None);
        Assert.True(installed.IsPermanent);

        await Assert.ThrowsAsync<ArgumentException>(() => _resources.UpdateEquipmentAsync(installed.Id,
            new("Static 1", "STATIC_GENERATOR", "READY", "x", null, null, null, null, true), Admin, CancellationToken.None));
        var error = Assert.Throws<SqliteException>(() => Execute($"UPDATE equipment SET is_permanent = 1, location_kind = 'CAMPUS', site_id = NULL, status = 'READY' WHERE id = {installed.Id}"));
        Assert.Contains("CHECK constraint failed", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HomeBaseCanBeSetClearedAndIsAudited()
    {
        Assert.Equal((null, "LR Campus"), ((await _resources.GetHomeBaseAsync(CancellationToken.None)).SiteId, (await _resources.GetHomeBaseAsync(CancellationToken.None)).Name));
        var site = await AddSiteAsync("North Yard");

        var set = await _resources.SetHomeBaseAsync(site, Admin, CancellationToken.None);
        Assert.Equal((site, "North Yard"), (set.SiteId!.Value, set.Name));
        await Assert.ThrowsAsync<ArgumentException>(() => _resources.SetHomeBaseAsync(999, Admin, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => _resources.SetHomeBaseAsync(0, Admin, CancellationToken.None));
        var cleared = await _resources.SetHomeBaseAsync(null, Admin, CancellationToken.None);
        Assert.Equal("LR Campus", cleared.Name);
        Assert.Equal(2, ReadAudit().Count(item => item.Type == "resource_home_base_updated"));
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
    public async Task ReplaceImportKeepsSiteIdsAndReturnsRemovedSiteReferencesToHomeBase()
    {
        var siteA = await AddSiteAsync("Site A");
        var siteB = await AddSiteAsync("Site B");
        var siteC = await AddSiteAsync("Site C");
        Execute($"UPDATE monitored_locations SET under_maintenance = 1 WHERE id = {siteA}");
        await _facilities.ReplaceSiteContactsAsync(siteA, [new("Desk", null, "desk@example.com")], CancellationToken.None);
        await _facilities.ReplaceSiteContactsAsync(siteC, [new("Gone", null, "gone@example.com")], CancellationToken.None);
        await _resources.SetHomeBaseAsync(siteB, Admin, CancellationToken.None);
        var installed = await _resources.CreateEquipmentAsync(
            new("Static 1", "STATIC_GENERATOR", "DEPLOYED", "Running", "SITE", siteB, null, null, true), Admin, CancellationToken.None);
        var tech = await _resources.CreatePersonnelAsync(new("Pat", "pat@example.com", null, "COMMITTED", "SITE", siteB), Admin, CancellationToken.None);
        await _resources.CreateEquipmentAsync(
            new("Gen 2", "MOBILE_GENERATOR", "DEPLOYED", "With Pat", "TECH", null, tech.Id, null), Admin, CancellationToken.None);

        var count = await _facilities.ImportLocationsAsync(
        [
            new("Site A", 35, -92, "NOC", null, "North", null),
            new("Site D", 37, -90, null, null, null, null),
            new("No coordinates", null, -90, null, null, null, null),
        ], "replace", Admin, CancellationToken.None);

        Assert.Equal(2, count);
        var sites = (await _facilities.GetLocationsAsync(CancellationToken.None)).ToDictionary(site => site.Name!);
        Assert.Equal(["Site A", "Site D"], sites.Keys.Order());
        Assert.Equal(siteA, sites["Site A"].Id);
        Assert.Equal(("North", (double?)35, true), (sites["Site A"].District, sites["Site A"].Latitude, sites["Site A"].UnderMaintenance));
        Assert.Equal("Desk", Assert.Single(await _facilities.GetSiteContactsAsync(siteA, CancellationToken.None) ?? []).Name);
        Assert.Equal(0L, Scalar("SELECT COUNT(*) FROM monitored_location_contacts WHERE name = 'Gone'"));

        // Site B was the home base: the setting falls back to LR Campus, and its references come home.
        Assert.Null((await _resources.GetHomeBaseAsync(CancellationToken.None)).SiteId);
        var movedTech = Assert.Single(await _resources.GetPersonnelAsync(CancellationToken.None));
        Assert.Equal(("CAMPUS", (int?)null), (movedTech.SiteKind, movedTech.SiteId));
        var items = (await _resources.GetEquipmentAsync(CancellationToken.None)).ToDictionary(item => item.Name);
        Assert.Equal(("CAMPUS", false, "MAINTENANCE"), (items["Static 1"].LocationKind, items["Static 1"].IsPermanent, items["Static 1"].Status));
        Assert.Contains("Site B", items["Static 1"].StatusDescription, StringComparison.Ordinal);
        Assert.Equal(("TECH", "CAMPUS"), (items["Gen 2"].LocationKind, items["Gen 2"].TechSiteKind!));
        Assert.Equal(installed.Id, items["Static 1"].Id);
        Assert.Contains(ReadAudit(), item => item.Type == "resource_personnel_returned");
    }

    [Fact]
    public async Task DangerZoneSiteClearReturnsReferencesToHomeBase()
    {
        var site = await AddSiteAsync("Site A");
        await _resources.CreatePersonnelAsync(new("Pat", "pat@example.com", null, "COMMITTED", "SITE", site), Admin, CancellationToken.None);
        await _resources.CreateEquipmentAsync(new("Gen", "MOBILE_GENERATOR", "READY", "x", "SITE", site, null, null), Admin, CancellationToken.None);

        await new SqliteDangerZoneStore(_connections).ClearTablesAsync(["monitored_locations"], Admin, CancellationToken.None);

        Assert.Empty(await _facilities.GetLocationsAsync(CancellationToken.None));
        Assert.Equal("CAMPUS", Assert.Single(await _resources.GetPersonnelAsync(CancellationToken.None)).SiteKind);
        Assert.Equal("CAMPUS", Assert.Single(await _resources.GetEquipmentAsync(CancellationToken.None)).LocationKind);
    }

    [Fact]
    public async Task CsvImportAddsAndUpdatesByIdOrNameAndResolvesSitesAndTechs()
    {
        var site = await AddSiteAsync("North Yard");
        var pat = await _resources.CreatePersonnelAsync(new("Pat", "pat@example.com", null, "AVAILABLE", null, null), Admin, CancellationToken.None);

        var techs = await _resources.ImportPersonnelAsync("""
            id,name,email,phone,status,site
            ,PAT,,501-555-0101,committed,north yard
            ,Sam,sam@example.com,'+1 501-555-0102,AVAILABLE,CAMPUS

            """, Admin, CancellationToken.None);
        Assert.Equal((2, 1, 1), (techs.ImportedRows, techs.Added, techs.Updated));
        var updated = (await _resources.GetPersonnelAsync(CancellationToken.None)).Single(tech => tech.Id == pat.Id);
        Assert.Equal(("PAT", (string?)null, "501-555-0101", "SITE", site), (updated.Name, updated.Email, updated.Phone, updated.SiteKind, updated.SiteId!.Value));
        Assert.Equal("+1 501-555-0102", (await _resources.GetPersonnelAsync(CancellationToken.None)).Single(tech => tech.Name == "Sam").Phone);

        var equipment = await _resources.ImportEquipmentAsync("""
            name,category,status,status_description,location_kind,site,tech,offsite_custodian,is_permanent
            Gen 1,MOBILE_GENERATOR,DEPLOYED,"With Pat, fueled",TECH,,Pat,,
            Static 1,STATIC_GENERATOR,MAINTENANCE,Oil change,SITE,North Yard,,,yes
            """, Admin, CancellationToken.None);
        Assert.Equal((2, 2, 0), (equipment.ImportedRows, equipment.Added, equipment.Updated));
        var items = (await _resources.GetEquipmentAsync(CancellationToken.None)).ToDictionary(item => item.Name);
        Assert.Equal((pat.Id, "With Pat, fueled"), (items["Gen 1"].TechId!.Value, items["Gen 1"].StatusDescription));
        Assert.True(items["Static 1"].IsPermanent);

        // The id column wins over the name, so a rename is an update.
        var renamed = await _resources.ImportEquipmentAsync(
            $"id,name,category,status,status_description\n{items["Gen 1"].Id},Gen 1A,MOBILE_GENERATOR,READY,Back\n", Admin, CancellationToken.None);
        Assert.Equal((1, 0, 1), (renamed.ImportedRows, renamed.Added, renamed.Updated));
        Assert.Contains(await _resources.GetEquipmentAsync(CancellationToken.None), item => item.Name == "Gen 1A" && item.LocationKind == "CAMPUS");
    }

    [Fact]
    public async Task RemotePersonnelCsvKeepsAvailableTechsOutsideMonitoredSites()
    {
        var result = await _resources.ImportPersonnelAsync("""
            name,email,phone,status,site_kind,site
            Remote Pat,remote@example.com,,available,remote,
            """, Admin, CancellationToken.None);

        Assert.Equal((1, 1, 0), (result.ImportedRows, result.Added, result.Updated));
        var tech = Assert.Single(await _resources.GetPersonnelAsync(CancellationToken.None));
        Assert.Equal(("AVAILABLE", "REMOTE", (int?)null, (string?)null),
            (tech.Status, tech.SiteKind, tech.SiteId, tech.SiteName));
    }

    [Fact]
    public async Task PersonnelCsvRoundTripsOffDutyEndAndLegacyCsvPreservesIt()
    {
        var futureUtc = DateTime.UtcNow.AddDays(10);
        futureUtc = new DateTime(futureUtc.Ticks / TimeSpan.TicksPerMinute * TimeSpan.TicksPerMinute, DateTimeKind.Utc);
        var centralLocal = DateTime.SpecifyKind(
            TimeZoneInfo.ConvertTimeFromUtc(futureUtc, TimeZoneInfo.FindSystemTimeZoneById("America/Chicago")),
            DateTimeKind.Unspecified);
        var tech = await _resources.CreatePersonnelAsync(
            new("Pat Tech", "pat@example.com", null, "OFF_DUTY", null, null, centralLocal),
            Admin,
            CancellationToken.None);
        var csvTime = centralLocal.ToString("yyyy-MM-dd'T'HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);

        await _resources.ImportPersonnelAsync(
            $"id,name,email,phone,status,site,off_duty_until\n{tech.Id},Pat Tech,pat@example.com,,OFF_DUTY,CAMPUS,{csvTime}",
            Admin,
            CancellationToken.None);
        Assert.Equal(futureUtc, Assert.Single(await _resources.GetPersonnelAsync(CancellationToken.None)).OffDutyUntilUtc);

        await _resources.ImportPersonnelAsync(
            $"id,name,email,phone,status,site\n{tech.Id},Pat Tech,pat@example.com,,OFF_DUTY,CAMPUS",
            Admin,
            CancellationToken.None);
        Assert.Equal(futureUtc, Assert.Single(await _resources.GetPersonnelAsync(CancellationToken.None)).OffDutyUntilUtc);

        await _resources.ImportPersonnelAsync(
            $"id,name,email,phone,status,site,off_duty_until\n{tech.Id},Pat Tech,pat@example.com,,OFF_DUTY,CAMPUS,",
            Admin,
            CancellationToken.None);
        Assert.Null(Assert.Single(await _resources.GetPersonnelAsync(CancellationToken.None)).OffDutyUntilUtc);
    }

    [Theory]
    [InlineData("name,category,status,status_description,site\nGen,MOBILE_GENERATOR,READY,x,Nowhere", "CSV row 2: Site 'Nowhere' does not exist.")]
    [InlineData("id,name,category,status,status_description\n999,Gen,MOBILE_GENERATOR,READY,x", "CSV row 2: id 999 does not match")]
    [InlineData("name,category,status,status_description\nGen,MOBILE_GENERATOR,READY,x\ngen,MOBILE_GENERATOR,READY,y", "CSV row 3: 'gen' appears more than once")]
    [InlineData("name,category,status,status_description\nGen,MOBILE_GENERATOR,READY,x\nRaft,HOVERCRAFT,READY,x", "CSV row 3: Equipment type HOVERCRAFT does not exist")]
    [InlineData("name,category,status,status_description\nGen,MOBILE_GENERATOR,DEPLOYED,x", "CSV row 2: DEPLOYED equipment must be")]
    [InlineData("name,status\nGen,READY", "missing required column(s): category, status_description")]
    [InlineData("name,category,status,status_description,colour\nGen,MOBILE_GENERATOR,READY,x,red", "Unsupported Equipment CSV column(s): colour")]
    public async Task CsvImportRejectsTheWholeFileOnAnyBadRow(string csv, string message)
    {
        var error = await Assert.ThrowsAsync<ArgumentException>(() =>
            _resources.ImportEquipmentAsync(csv, Admin, CancellationToken.None));
        Assert.Contains(message, error.Message, StringComparison.Ordinal);
        Assert.Empty(await _resources.GetEquipmentAsync(CancellationToken.None));
    }

    [Fact]
    public async Task ForeignKeysAreEnforcedOnRawConnections()
    {
        await AddSiteAsync("Site A");
        var error = Assert.Throws<SqliteException>(() => Execute("""
            INSERT INTO personnel (name, phone, status, site_kind, site_id, created_at, updated_at)
            VALUES ('x', 'y', 'AVAILABLE', 'SITE', 4242, '2026-12-01', '2026-12-01')
            """));
        Assert.Contains("FOREIGN KEY constraint failed", error.Message, StringComparison.Ordinal);
    }

    private async Task<int> AddSiteAsync(string name, string locationType = "NOC")
    {
        await _facilities.ImportLocationsAsync([new(name, 34, -92, locationType, null, null, null)], "add", Admin, CancellationToken.None);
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

    [Fact]
    public async Task EquipmentTypesAreDataThatEquipmentMustReference()
    {
        Assert.Equal(["MOBILE_GENERATOR", "STATIC_GENERATOR", "REPLACEMENT_EQUIPMENT"],
            (await _resources.GetEquipmentCategoriesAsync(CancellationToken.None)).Select(category => category.Key).ToArray());

        var trailer = await _resources.CreateEquipmentCategoryAsync("  Fuel trailer (500 gal) ", Admin, CancellationToken.None);
        Assert.Equal(("FUEL_TRAILER_500_GAL", "Fuel trailer (500 gal)", 3, 0), (trailer.Key, trailer.Label, trailer.SortOrder, trailer.ItemCount));
        Assert.Contains("already exists", Assert.Throws<ArgumentException>(() =>
            _resources.CreateEquipmentCategoryAsync("MOBILE generator", Admin, CancellationToken.None).GetAwaiter().GetResult()).Message);

        var item = await _resources.CreateEquipmentAsync(new EquipmentInput("Trailer 1", "fuel_trailer_500_gal", "READY", "Full", null, null, null, null), Admin, CancellationToken.None);
        Assert.Equal("FUEL_TRAILER_500_GAL", item.Category);
        Assert.Contains("does not exist", Assert.Throws<ArgumentException>(() =>
            _resources.CreateEquipmentAsync(new EquipmentInput("Ghost", "HOVERCRAFT", "READY", "x", null, null, null, null), Admin, CancellationToken.None).GetAwaiter().GetResult()).Message);

        // Renaming keeps the key, so the item keeps its type; a type in use cannot be deleted.
        Assert.Equal("Fuel trailer", (await _resources.RenameEquipmentCategoryAsync(trailer.Key, "Fuel trailer", Admin, CancellationToken.None)).Label);
        Assert.Contains("used by 1", Assert.Throws<ArgumentException>(() =>
            _resources.DeleteEquipmentCategoryAsync(trailer.Key, Admin, CancellationToken.None).GetAwaiter().GetResult()).Message);
        await _resources.DeleteEquipmentAsync(item.Id, Admin, CancellationToken.None);
        await _resources.DeleteEquipmentCategoryAsync(trailer.Key, Admin, CancellationToken.None);
        Assert.Throws<KeyNotFoundException>(() => _resources.DeleteEquipmentCategoryAsync(trailer.Key, Admin, CancellationToken.None).GetAwaiter().GetResult());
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
