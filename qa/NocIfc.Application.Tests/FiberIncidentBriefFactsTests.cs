using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class FiberIncidentBriefFactsTests
{
    private static readonly DateTime Started = new(2026, 12, 16, 14, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Facts_quote_affected_and_restored_lengths_in_miles_and_kilometers()
    {
        var facts = FiberIncidentBriefCommands.BuildFacts(Detail(Section(1, 3218.688, "RESTORED"), Section(2, 1609.344, "UNREPAIRED")), Started.AddMinutes(90));

        Assert.Contains("Affected spans: 2; restored: 1; unresolved: 1", facts);
        Assert.Contains("Affected fiber: 3.00 mi (4.83 km)\n", facts.ReplaceLineEndings("\n"));
        Assert.Contains("Restored fiber: 2.00 mi (3.22 km)", facts);
        Assert.Contains("open for 1h 30m", facts);
        Assert.Contains("Started: 2026-12-16 08:00", facts); // US Central
        Assert.Contains("INITIAL range SPL-1 -> SPL-2: 2 spans, 1 restored, 1 unresolved", facts);
        Assert.DoesNotContain("span-1", facts);
        Assert.DoesNotContain("span-2", facts);
    }

    [Fact]
    public void Facts_flag_unknown_span_lengths_as_incomplete()
    {
        var facts = FiberIncidentBriefCommands.BuildFacts(Detail(Section(1, 1000, "UNREPAIRED"), Section(2, null, "UNREPAIRED")), Started);

        Assert.Contains("Affected fiber: 0.62 mi (1.00 km) (incomplete: some span lengths are unknown)", facts);
        Assert.Contains("INITIAL range SPL-1 -> SPL-2: 2 spans, 0 restored, 2 unresolved; length incomplete", facts);
        Assert.DoesNotContain("span-2", facts);
    }

    [Fact]
    public async Task GetBriefStripsEmojiFromPreviouslySavedContent()
    {
        var saved = new FiberIncidentBrief("Legacy🚨 brief", Started);
        var commands = new FiberIncidentBriefCommands(null!, new BriefStore(saved), null!, null!);

        var result = await commands.GetAsync(7, CancellationToken.None);

        Assert.Equal("Legacy brief", result?.Content);
    }

    private static FiberIncidentDetail Detail(params IncidentSection[] sections)
    {
        var route = new IncidentRouteSnapshot(1, 7, "INITIAL", "SPL-1", "SPL-2", "READY", Started, "rev-1", null, null, null);
        return new FiberIncidentDetail(
            new FiberIncident(7, "ACTIVE", Started, "Little Rock HQ", "Conway Sub", "SPL-1", "SPL-2", "Jordan", "501-555-0100", null,
                "READY", null, null, null, null, null, Started, 1, Started, null, null),
            [route],
            sections,
            sections.Select((section, index) => new IncidentRouteSpan(route.Id, section.Id, index)).ToArray(),
            [], [], [], []);
    }

    private static IncidentSection Section(int id, double? meters, string state) =>
        new(id, 7, $"span-{id}", $"Span {id}", "A", "B", "{}", meters, state, null, null, null);

    private sealed class BriefStore(FiberIncidentBrief? brief) : IFiberIncidentBriefStore
    {
        public Task<FiberIncidentBrief?> GetBriefAsync(int incidentId, CancellationToken cancellationToken) =>
            Task.FromResult(brief);

        public Task SaveBriefAsync(int incidentId, string content, DateTime generatedAtUtc, CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }
}
