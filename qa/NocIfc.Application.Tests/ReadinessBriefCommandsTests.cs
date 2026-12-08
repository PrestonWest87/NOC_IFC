using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Application.Features.Resources;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Resources;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class ReadinessBriefCommandsTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"nocifc-readiness-{Guid.NewGuid():N}.db");

    public void Dispose() => File.Delete(_path);

    [Fact]
    public void ReadinessPoolsEquipmentTechsAndSitesLikeTheBoard()
    {
        var now = DateTime.UtcNow;
        EquipmentEntry Item(int id, string status, string kind, int? site = null, int? tech = null, int? techSite = null, bool permanent = false) =>
            new(id, $"Item {id}", "MOBILE_GENERATOR", status, "note", kind, site, site is null ? null : $"Site {site}", tech, tech is null ? null : $"Tech {tech}",
                techSite is null ? (tech is null ? null : "CAMPUS") : "SITE", techSite, techSite is null ? null : $"Site {techSite}", null, permanent, now, now, null);
        PersonnelEntry Tech(int id, string status, int? site = null) =>
            new(id, $"Tech {id}", null, "501-555-0100", status, site is null ? "CAMPUS" : "SITE", site, site is null ? null : $"Site {site}", now, now, null);
        ResourceSiteEntry Site(int id, string status) => new(id, $"Site {id}", 34, -92, "Fiber Hut", status,
            status == "GOOD" ? null : now, status == "GOOD" ? null : "operator");

        var readiness = ResourceReadiness.Build(
            [Item(1, "READY", "CAMPUS"), Item(2, "DEPLOYED", "TECH", tech: 1, techSite: 1), Item(3, "MAINTENANCE", "CAMPUS"),
             Item(4, "READY", "SITE", site: 3, permanent: true), Item(5, "FAILED", "SITE", site: 4), Item(6, "UNAVAILABLE", "OFFSITE"),
             Item(7, "FAILED", "SITE", site: 4, permanent: true), Item(8, "DEPLOYED", "SITE", site: 5, permanent: true)],
            [Tech(1, "COMMITTED", site: 1), Tech(2, "AVAILABLE"), Tech(3, "OFF_DUTY"), Tech(4, "EN_ROUTE")],
            [Site(1, "DOWN"), Site(2, "DEGRADED"), Site(3, "GOOD"), Site(4, "GOOD"), Site(5, "GOOD")],
            new HomeBase(null, null),
            [new("MOBILE_GENERATOR", "Mobile generator", 0, 8), new("FUEL_TRAILER", "Fuel trailer", 1, 0)]);

        // FAILED movable equipment is counted at 0; UNAVAILABLE stays excluded. Permanent DEPLOYED is in use, not ready.
        Assert.Equal((1d, 4, 25), (readiness.Equipment.Points, readiness.Equipment.Total, readiness.Equipment.Percent!.Value));
        Assert.Equal((1.5d, 4, 38), (readiness.Personnel.Points, readiness.Personnel.Total, readiness.Personnel.Percent!.Value));
        Assert.Equal((2.5, 5, 50), (readiness.Sites.Points, readiness.Sites.Total, readiness.Sites.Percent!.Value));
        Assert.Equal((1d, 3, 33), (readiness.Installed.Points, readiness.Installed.Total, readiness.Installed.Percent!.Value));
        Assert.Equal((2.5d, 8, 31), (readiness.Deployable.Points, readiness.Deployable.Total, readiness.Deployable.Percent!.Value));
        Assert.Equal((3.5, 8, 44), (readiness.Site.Points, readiness.Site.Total, readiness.Site.Percent!.Value));
        // Equipment a tech carries counts at the tech's site; manually saved site states persist until equipment changes.
        Assert.Contains("- Site 1 [DOWN] set by operator: tech Tech 1 (COMMITTED), Item 2 (DEPLOYED)", readiness.Facts);
        Assert.Contains("- Site 2 [DEGRADED] set by operator: NO RESOURCES ASSIGNED", readiness.Facts);
        Assert.Contains("- Site 4 [DEGRADED]: Item 5 (FAILED), Item 7 (FAILED)", readiness.Facts);
        Assert.Contains("- Site 5 [DEGRADED]: Item 8 (DEPLOYED)", readiness.Facts);
        Assert.Contains("Deployable readiness (movable equipment and weighted techs): 31% (2.5 of 8)", readiness.Facts);
        Assert.Contains("Tech readiness: 38% (1.5 of 4) weighted points (AVAILABLE=1, EN_ROUTE=0.5, COMMITTED=0, OFF_DUTY=0). Status counts: AVAILABLE 1, EN_ROUTE 1, COMMITTED 1, OFF_DUTY 1.", readiness.Facts);
        Assert.Contains("Site readiness (fiber sites and permanent installs): 44% (3.5 of 8)", readiness.Facts);
        Assert.Contains("Equipment readiness: 25% (1 of 4) movable items Ready. READY 1, DEPLOYED 1, MAINTENANCE 1, FAILED 1. FAILED scores 0; UNAVAILABLE items are excluded.", readiness.Facts);
        Assert.Contains("Permanent install readiness: 33% (1 of 3) READY for use; DEPLOYED means in use and scores 0.", readiness.Facts);
        Assert.Contains("- Item 7 (Mobile generator) [FAILED] at Site 4", readiness.Facts);
        Assert.Contains("  Mobile generator: 1 of 4 Ready (1 deployed, 1 in maintenance; 1 failed (counted at 0); 1 unavailable, not counted; 1 of 3 permanent installs ready)", readiness.Facts);
        Assert.Contains("Movable equipment not counted: 1 UNAVAILABLE (with an outside custodian)", readiness.Facts);
        Assert.Contains("- Item 5 (Mobile generator) [FAILED]", readiness.Facts);
        Assert.Contains("  Fuel trailer: no movable items", readiness.Facts);
        Assert.Contains("- Item 3 (Mobile generator) [MAINTENANCE]", readiness.Facts);
        Assert.Contains("Permanent installs not ready (DEPLOYED means in use)", readiness.Facts);
        Assert.Contains("- Item 8 (Mobile generator) [DEPLOYED] at Site 5", readiness.Facts);
    }

    [Fact]
    public void EquipmentDerivesOneStatusAndManualStatusOverridesIt()
    {
        var now = DateTime.UtcNow;
        EquipmentEntry Item(int id, string status, string kind, int? site = null, int? tech = null, int? techSite = null, bool permanent = false) =>
            new(id, $"Item {id}", "MOBILE_GENERATOR", status, "note", kind, site, site is null ? null : $"Site {site}", tech, tech is null ? null : $"Tech {tech}",
                techSite is null ? (tech is null ? null : "CAMPUS") : "SITE", techSite, techSite is null ? null : $"Site {techSite}", null, permanent, now, now, null);
        ResourceSiteEntry Site(int id, string status, bool manual = false) =>
            new(id, $"Site {id}", 34, -92, "Fiber Hut", status, manual ? now : null, manual ? "operator" : null);

        Assert.Equal("DEGRADED", ResourceSiteStatusRules.Resolve(Site(1, "GOOD"), [Item(1, "FAILED", "SITE", site: 1)]));
        Assert.Equal("GOOD", ResourceSiteStatusRules.Resolve(Site(1, "GOOD"), []));
        Assert.Equal("DEGRADED", ResourceSiteStatusRules.Resolve(Site(2, "GOOD"), [Item(2, "FAILED", "TECH", tech: 1, techSite: 2)]));
        Assert.Equal("DEGRADED", ResourceSiteStatusRules.Resolve(Site(3, "GOOD"), [Item(3, "DEPLOYED", "SITE", site: 3, permanent: true)]));
        Assert.Equal("GOOD", ResourceSiteStatusRules.Resolve(Site(4, "GOOD"), [Item(4, "DEPLOYED", "SITE", site: 4)]));
        Assert.Equal("GOOD", ResourceSiteStatusRules.Resolve(Site(5, "GOOD"), [Item(5, "FAILED", "CAMPUS")]));
        Assert.Equal("DOWN", ResourceSiteStatusRules.Resolve(Site(6, "DOWN", manual: true), [Item(6, "FAILED", "SITE", site: 6)]));
        Assert.Equal("DEGRADED", ResourceSiteStatusRules.Resolve(Site(7, "DEGRADED", manual: true), []));
        Assert.Equal("GOOD", ResourceSiteStatusRules.Resolve(Site(8, "GOOD", manual: true), [Item(8, "FAILED", "SITE", site: 8)]));
    }

    [Fact]
    public async Task SavesASuccessfulBriefAndKeepsItWhenTheNextOneFails()
    {
        DatabaseMigrator.Migrate(_path);
        using (var context = NocIfcDbContext.Create(_path))
        {
            DatabaseSeeder.Seed(context, new SeedOptions("pw", null, DemoData: true), NullLogger.Instance);
        }
        var store = new SqliteResourceStore(new SqliteConnectionFactory($"sqlite:///{_path}"));
        // An administrator-added type flows into the brief by its label.
        var admin = new NocIfc.Domain.Identity.AuthenticatedUser(1, "admin", "admin", [], [], []);
        var resources = new ResourceCommands(store);
        var trailer = await resources.CreateEquipmentCategoryAsync("Fuel trailer", admin, CancellationToken.None);
        await resources.CreateEquipmentAsync(new EquipmentInput("Trailer 1", trailer.Key, "READY", "Full", "CAMPUS", null, null, null), admin, CancellationToken.None);
        var llm = new StubLlm(new LlmChatCompletionResult(true, "## Readiness Summary (BLUF)\nAll good.", null), new LlmChatCompletionResult(false, null, "timeout"));
        var commands = new ReadinessBriefCommands(store, new StubSettings(), llm);
        var stages = new List<string>();

        var first = await commands.GenerateAsync(progress => stages.Add(progress.Stage), CancellationToken.None);
        Assert.True(first.Success);
        Assert.Equal("complete", stages[^1]);
        Assert.Contains("Pine Bluff Fiber Hut [DOWN]", llm.Facts[0]);
        Assert.Contains("  Fuel trailer: 1 of 1 Ready", llm.Facts[0]);
        var saved = await commands.GetLatestAsync(CancellationToken.None);
        Assert.Equal("## Readiness Summary (BLUF)\nAll good.", saved.Content);
        Assert.NotNull(saved.GeneratedAt);

        var second = await commands.GenerateAsync(progress => stages.Add(progress.Stage), CancellationToken.None);
        Assert.False(second.Success);
        Assert.Contains("timeout", second.Message);
        Assert.Equal(saved, await commands.GetLatestAsync(CancellationToken.None));
    }

    private sealed class StubSettings : IAiSmtpSettingsStore
    {
        public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) => Task.FromResult<AiSmtpSettings?>(new(
            "https://llm.example.test", "openai_compatible", true, "test-model", true, 128_000, false, null, null, null, null, null, false));
        public Task<string> GetSavedLlmApiKeyForProviderAsync(string provider, CancellationToken cancellationToken) => Task.FromResult("key");
        public Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubLlm(params LlmChatCompletionResult[] results) : ILlmChatCompletionClient
    {
        public List<string> Facts { get; } = [];
        public Task<LlmChatCompletionResult> CompleteAsync(LlmProviderSettings settings, IReadOnlyList<LlmChatMessage> messages, double temperature,
            int maxTokens, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Facts.Add(messages[^1].Content);
            return Task.FromResult(results[Facts.Count - 1]);
        }
    }
}
