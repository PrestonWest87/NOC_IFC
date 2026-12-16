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
    }

    [Fact]
    public void Facts_flag_unknown_span_lengths_as_incomplete()
    {
        var facts = FiberIncidentBriefCommands.BuildFacts(Detail(Section(1, 1000, "UNREPAIRED"), Section(2, null, "UNREPAIRED")), Started);

        Assert.Contains("Affected fiber: 0.62 mi (1.00 km) (incomplete: some span lengths are unknown)", facts);
        Assert.Contains("span-2): UNREPAIRED, length unknown", facts);
    }

    private static FiberIncidentDetail Detail(params IncidentSection[] sections) => new(
        new FiberIncident(7, "ACTIVE", Started, "Little Rock HQ", "Conway Sub", "SPL-1", "SPL-2", "Jordan", "501-555-0100", null,
            "READY", null, null, null, null, null, Started, 1, Started, null, null),
        [], sections, [], [], [], [], []);

    private static IncidentSection Section(int id, double? meters, string state) =>
        new(id, 7, $"span-{id}", $"Span {id}", "A", "B", "{}", meters, state, null, null, null);
}
