using System.Text.Json;
using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Domain.Dashboard;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class InternalRiskQueriesTests
{
    [Fact]
    public async Task AppliesHistoryBoundsAndPassesRequestedWindow()
    {
        var store = new StubStore();
        var queries = new InternalRiskQueries(store);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queries.GetHistoryAsync(0, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queries.GetHistoryAsync(366, CancellationToken.None));
        Assert.Equal(0, store.HistoryCalls);

        await queries.GetHistoryAsync(28, CancellationToken.None);
        Assert.Equal(1, store.HistoryCalls);
        Assert.InRange(store.SinceUtc, DateTime.UtcNow.AddDays(-28).AddSeconds(-2), DateTime.UtcNow.AddDays(-28).AddSeconds(1));
    }

    [Fact]
    public async Task MarksAnOldSnapshotPartialWithoutDiscardingItsLastGoodScore()
    {
        using var hardware = JsonDocument.Parse("[]");
        using var software = JsonDocument.Parse("[]");
        var old = DateTime.UtcNow.AddHours(-5);
        var assessment = new CisRiskAssessment(
            CisRiskAssessmentScopes.Internal, 2, "YELLOW", CisRiskAssessmentStatuses.Complete, old,
            [], [new CisRiskComponent("internal", 5, 3, 5, 3, 2, "YELLOW")],
            [new CisRiskAdjustment("internal", "auto", 3, 3, null, null, 0)]);
        var store = new StubStore
        {
            LatestSnapshot = new InternalRiskSnapshotEntry(
                1, old, 2, "YELLOW", 1, 1, 0, hardware.RootElement.Clone(), software.RootElement.Clone(),
                "auto", "{}", assessment),
        };

        var result = await new InternalRiskQueries(store).GetLatestAsync(CancellationToken.None);

        Assert.Equal(CisRiskAssessmentStatuses.Partial, result?.Assessment?.Status);
        Assert.Equal(2, result?.Assessment?.Score);
        Assert.Equal("YELLOW", result?.Assessment?.Level);
        Assert.Contains(result!.Assessment!.Evidence, item => item.Kind == "snapshot_freshness");
    }

    private sealed class StubStore : IInternalRiskStore
    {
        public int HistoryCalls { get; private set; }
        public DateTime SinceUtc { get; private set; }
        public InternalRiskSnapshotEntry? LatestSnapshot { get; init; }

        public Task<InternalRiskAssetInventory> GetAssetInventoryAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new InternalRiskAssetInventory([], []));

        public Task<InternalRiskSnapshotEntry?> GetLatestAsync(CancellationToken cancellationToken) =>
            Task.FromResult(LatestSnapshot);

        public Task<IReadOnlyList<InternalRiskHistoryPoint>> GetHistoryAsync(DateTime sinceUtc, CancellationToken cancellationToken)
        {
            HistoryCalls++;
            SinceUtc = sinceUtc;
            return Task.FromResult<IReadOnlyList<InternalRiskHistoryPoint>>([]);
        }

        public Task SaveSnapshotAsync(InternalRiskSnapshotEntry snapshot, CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
