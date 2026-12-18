using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class FiberIncidentBoardMetricsTests
{
    [Fact]
    public void SummarizesCountedGroupsAndCountsSharedSpansOnce()
    {
        var now = new DateTime(2026, 12, 15, 20, 0, 0, DateTimeKind.Utc);
        var routeFreshness = new FiberNetworkLinkStatus("splice", GisLinkStatus.NotVerified, null, null, null, null);
        var records = new[]
        {
            new FiberIncidentBoardRecord(
                Incident(1, now.AddHours(-1)),
                [Section(1, 1, "SPAN-A", 100, "DAMAGED"), Section(2, 1, "SPAN-B", 200, "RESTORED")],
                [
                    Group(1, 1, 1, "AECC", "Splicing", 3, now.AddMinutes(-20)),
                    Group(2, 1, 2, "FiberCo", "Boring", 2, now.AddMinutes(-30), completed: now.AddMinutes(-5)),
                ]),
            new FiberIncidentBoardRecord(
                Incident(2, now.AddMinutes(-30)),
                [Section(3, 2, "SPAN-A", 100, "DAMAGED"), Section(4, 2, "SPAN-C", null, "DAMAGED")],
                [
                    Group(3, 2, 2, "FiberCo", "Boring", 1, null),
                    Group(4, 2, 3, "CableCo", "Restoration", 4, now.AddMinutes(-15), released: now.AddMinutes(-2)),
                ]),
            new FiberIncidentBoardRecord(
                Incident(3, now.AddDays(-1), "CLOSED"),
                [Section(5, 3, "CLOSED-SPAN", 500, "DAMAGED")],
                [Group(5, 3, 1, "AECC", "Splicing", 6, now)]),
        };

        var board = FiberIncidentBoardMetrics.Build(records, now, [routeFreshness]);

        Assert.Equal(2, board.Totals.ActiveIncidentCount);
        Assert.Equal(3, board.Totals.UniqueActiveSpanCount);
        Assert.Equal(300d, board.Totals.TotalUniqueSpanLengthM);
        Assert.False(board.Totals.LengthMeasurementsComplete);
        Assert.Equal(10, board.Totals.AssignedCrewCount);
        Assert.Equal(9, board.Totals.DispatchedCrewCount);
        Assert.Equal(4, board.Totals.IncompleteCrewCount);
        Assert.Equal(3, board.Totals.DeployedCrewCount);
        Assert.Equal(3, board.Totals.CrewBreakdown.Count);
        Assert.Equal(0, Assert.Single(board.Totals.CrewBreakdown, group => group.CompanyName == "CableCo").IncompleteCount);
        Assert.Equal(4, board.SpanOverlays.Count);
        Assert.Single(board.GisLinks);

        var first = board.Incidents[0];
        Assert.Equal(60, first.AgeMinutes);
        Assert.Equal(300d, first.TotalMeasuredLengthM);
        Assert.Equal(200d, first.RestoredMeasuredLengthM);
        Assert.Equal(100d * 2 / 3, first.RestorationPercent!.Value, 6);
        Assert.True(first.LengthMeasurementsComplete);
        Assert.Equal(3, first.DeployedCrewCount);

        var second = board.Incidents[1];
        Assert.Equal(100d, second.TotalMeasuredLengthM);
        Assert.Null(second.RestorationPercent);
        Assert.False(second.LengthMeasurementsComplete);
        Assert.Equal(0, second.DeployedCrewCount); // Released groups stop counting as deployed without requiring completion.
    }

    [Fact]
    public void ConflictingSharedSpanLengthsAreMarkedIncompleteAndExcludedFromTotal()
    {
        var now = DateTime.UtcNow;
        var records = new[]
        {
            new FiberIncidentBoardRecord(Incident(1, now), [Section(1, 1, "SPAN-A", 100, "DAMAGED")], []),
            new FiberIncidentBoardRecord(Incident(2, now), [Section(2, 2, "SPAN-A", 120, "DAMAGED")], []),
        };

        var board = FiberIncidentBoardMetrics.Build(records, now, []);

        Assert.Equal(1, board.Totals.UniqueActiveSpanCount);
        Assert.Null(board.Totals.TotalUniqueSpanLengthM);
        Assert.False(board.Totals.LengthMeasurementsComplete);
    }

    private static FiberIncident Incident(int id, DateTime startedAt, string status = "ACTIVE") => new(
        id, status, startedAt, "A", "Z", "S1", "S2", "NOC", "501-555-0101", null,
        "READY", null, null, null, null, null, startedAt, 1, startedAt, null, null);

    private static IncidentSection Section(int id, int incidentId, string spanId, double? length, string state) => new(
        id, incidentId, spanId, spanId, "S1", "S2",
        "{\"type\":\"LineString\",\"coordinates\":[[-92.2,34.8],[-92.1,34.9]]}",
        length, state, state == "RESTORED" ? DateTime.UtcNow : null, null, "fixture-revision");

    private static IncidentCrewGroup Group(
        int id,
        int incidentId,
        int crewTypeId,
        string company,
        string crewType,
        int count,
        DateTime? dispatched,
        DateTime? completed = null,
        DateTime? released = null)
    {
        var now = DateTime.UtcNow;
        return new IncidentCrewGroup(id, incidentId, crewTypeId, company, crewType, count, [$"Lead {id}"],
            dispatched, null, null, completed, released, now, 1, now, 1);
    }
}
