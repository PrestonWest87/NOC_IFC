using System.Text.Json;
using NocIfc.Api.Contracts;
using NocIfc.Domain.Dashboard;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class ExecutiveIntelContractsTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    [Fact]
    public void ExecutiveIntelResponseIncludesTheCalculatedDomainAndOverallAssessments()
    {
        var now = new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc);
        var cyber = new CisRiskAssessment(
            CisRiskAssessmentScopes.GlobalCyber, 4, "ORANGE", CisRiskAssessmentStatuses.Partial, now,
            [new CisRiskEvidence("source", "cisa_kev", "stale", now)],
            [new CisRiskComponent("cyber", 5, 4, 5, 4, 4, "ORANGE", CisRiskAssessmentStatuses.Partial)],
            [new CisRiskAdjustment("cyber", "auto", 3, 3, null, null, 0)]);
        var physical = new CisRiskAssessment(
            CisRiskAssessmentScopes.GlobalPhysical, -1, "YELLOW", CisRiskAssessmentStatuses.Complete, now,
            [],
            [new CisRiskComponent("physical", 3, 2, 3, 2, -1, "YELLOW")],
            [new CisRiskAdjustment("physical", "auto", 3, 3, null, null, 0)]);
        var overall = new CisRiskAssessment(
            CisRiskAssessmentScopes.Global, 4, "ORANGE", CisRiskAssessmentStatuses.Partial, now,
            cyber.Evidence,
            [.. cyber.Components, .. physical.Components],
            [.. cyber.Adjustments, .. physical.Adjustments]);
        var report = new ExecutiveIntelReport(
            "2026-12-10T12:00:00Z", "ORANGE", "YELLOW", "physical", "ORANGE", "cyber", 4,
            [], [], [], [], 4, -1, 20, 25, "auto",
            new ExecutiveRiskOverrides(
                new ExecutiveRiskOverride(5, 5), new ExecutiveRiskOverride(4, 4),
                new ExecutiveRiskOverride(3, 3), new ExecutiveRiskOverride(2, 2)),
            cyber, physical, overall);

        using var json = JsonDocument.Parse(JsonSerializer.Serialize(ExecutiveIntelResponse.From(report), WebJson));
        var root = json.RootElement;

        Assert.Equal("partial", root.GetProperty("cyber_assessment").GetProperty("status").GetString());
        Assert.Equal("cisa_kev", root.GetProperty("cyber_assessment").GetProperty("evidence")[0].GetProperty("reference").GetString());
        Assert.Equal(5, root.GetProperty("cyber_assessment").GetProperty("components")[0].GetProperty("criticality").GetInt32());
        Assert.Equal(-1, root.GetProperty("physical_assessment").GetProperty("score").GetInt32());
        Assert.Equal(4, root.GetProperty("overall_assessment").GetProperty("score").GetInt32());
        Assert.Equal("ORANGE", root.GetProperty("overall_assessment").GetProperty("level").GetString());
        Assert.Equal("partial", root.GetProperty("overall_assessment").GetProperty("status").GetString());
    }
}
