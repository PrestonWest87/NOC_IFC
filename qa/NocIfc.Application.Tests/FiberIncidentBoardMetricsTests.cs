using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class FiberIncidentBoardMetricsTests
{
    [Fact]
    public void SummarizesActiveIncidentsAndCountsSharedSpansOnce()
    {
        var now = new DateTime(2026, 12, 15, 20, 0, 0, DateTimeKind.Utc);
        var routeFreshness = new FiberNetworkLinkStatus("splice", GisLinkStatus.NotVerified, null, null, null, null);
        var records = new[]
        {
            new FiberIncidentBoardRecord(
                Incident(1, now.AddHours(-1)),
                [Section(1, 1, "SPAN-A", 100, "DAMAGED"), Section(2, 1, "SPAN-B", 200, "RESTORED")],
                [
                    Crew(1, 1, "AECC", now.AddMinutes(-20), null),
                    Crew(2, 1, "CONTRACTOR", now.AddMinutes(-30), now.AddMinutes(-5)),
                ]),
            new FiberIncidentBoardRecord(
                Incident(2, now.AddMinutes(-30)),
                [Section(3, 2, "SPAN-A", 100, "DAMAGED"), Section(4, 2, "SPAN-C", null, "DAMAGED")],
                [Crew(3, 2, "CONTRACTOR", null, null)]),
            new FiberIncidentBoardRecord(
                Incident(3, now.AddDays(-1), "CLOSED"),
                [Section(5, 3, "CLOSED-SPAN", 500, "DAMAGED")],
                [Crew(4, 3, "AECC", now, null)]),
        };

        var board = FiberIncidentBoardMetrics.Build(records, now, [routeFreshness]);

        Assert.Equal(2, board.Totals.ActiveIncidentCount);
        Assert.Equal(3, board.Totals.UniqueActiveSpanCount);
        Assert.Equal(300d, board.Totals.TotalUniqueSpanLengthM);
        Assert.False(board.Totals.LengthMeasurementsComplete);
        Assert.Equal(3, board.Totals.AssignedCrewCount);
        Assert.Equal(2, board.Totals.DispatchedCrewCount);
        Assert.Equal(2, board.Totals.IncompleteCrewCount);
        Assert.Equal(1, board.Totals.DeployedAeccCrewCount);
        Assert.Equal(0, board.Totals.DeployedContractorCrewCount);
        Assert.Equal(4, board.SpanOverlays.Count);
        Assert.Single(board.GisLinks);

        var first = board.Incidents[0];
        Assert.Equal(60, first.AgeMinutes);
        Assert.Equal(300d, first.TotalMeasuredLengthM);
        Assert.Equal(200d, first.RestoredMeasuredLengthM);
        Assert.Equal(100d * 2 / 3, first.RestorationPercent!.Value, 6);
        Assert.True(first.LengthMeasurementsComplete);

        var second = board.Incidents[1];
        Assert.Equal(100d, second.TotalMeasuredLengthM);
        Assert.Null(second.RestorationPercent);
        Assert.False(second.LengthMeasurementsComplete);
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

    private static IncidentCrewAssignment Crew(int id, int incidentId, string type, DateTime? dispatchedAt, DateTime? completedAt) => new(
        id, incidentId, id, type, type == "CONTRACTOR" ? "FiberCo" : "AECC", $"Crew {id}", null, null, null,
        dispatchedAt, null, null, completedAt, DateTime.UtcNow, 1);
}
