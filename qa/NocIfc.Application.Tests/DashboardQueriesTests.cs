using NocIfc.Tests;
using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Domain.Dashboard;
using NocIfc.Domain.Identity;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class DashboardQueriesTests
{
    [Fact]
    public async Task BoundsReadsAndFiltersSavedBriefsByTabGrant()
    {
        var store = new StubStore();
        var queries = new DashboardQueries(store);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queries.GetHazardsAsync(0, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queries.GetHazardsAsync(101, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queries.GetThreatTrendsAsync(0, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queries.GetThreatTrendsAsync(91, CancellationToken.None));

        var reader = TestIdentity.User(
            8,
            "viewer",
            "analyst",
            [],
            ["Tab: Dashboards -> Operational", "Tab: Dashboards -> Internal Risk"],
            []);
        var briefs = await queries.GetBriefsAsync(reader, CancellationToken.None);
        Assert.Equal("shift summary", briefs["rolling_summary"]);
        Assert.Null(briefs["internal_brief"]);
        Assert.DoesNotContain("global_brief", briefs.Keys);
        Assert.DoesNotContain("unified_brief", briefs.Keys);

        var admin = await queries.GetBriefsAsync(
            TestIdentity.User(1, "admin", "admin", [], [], []), CancellationToken.None);
        Assert.Equal("global ", admin["global_brief"]);
        Assert.Equal("unified ", admin["unified_brief"]);
    }

    [Fact]
    public async Task RecordsCurrentMetricsIntoTheUtcHourAndBoundsHistoryReads()
    {
        var store = new StubStore { Metrics = new DashboardMetrics(4, 12, 2, 1) };
        var queries = new DashboardQueries(store);

        var before = DateTime.UtcNow;
        await queries.RecordMetricSampleAsync(CancellationToken.None);

        var (hour, metrics) = Assert.Single(store.Recorded);
        Assert.Equal(new DashboardMetrics(4, 12, 2, 1), metrics);
        Assert.Equal(DateTimeKind.Utc, hour.Kind);
        Assert.Equal(0, hour.Minute);
        Assert.Equal(0, hour.Second);
        Assert.InRange(hour, before.AddHours(-1), before);
        Assert.Equal(TimeSpan.FromDays(1), store.MetricsWindow);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queries.GetMetricHistoryAsync(0, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queries.GetMetricHistoryAsync(721, CancellationToken.None));
        Assert.Empty(await queries.GetMetricHistoryAsync(168, CancellationToken.None));
    }

    private sealed class StubStore : IOperationalDashboardStore
    {
        public DashboardMetrics Metrics { get; init; } = new(0, 0, 0, 0);
        public TimeSpan? MetricsWindow { get; private set; }
        public List<(DateTime Hour, DashboardMetrics Metrics)> Recorded { get; } = [];

        public Task<DashboardMetrics> GetMetricsAsync(DateTime sinceUtc, DateTime nowUtc, CancellationToken cancellationToken)
        {
            MetricsWindow = nowUtc - sinceUtc;
            return Task.FromResult(Metrics);
        }

        public Task RecordMetricSampleAsync(DateTime hourUtc, DashboardMetrics metrics, CancellationToken cancellationToken)
        {
            Recorded.Add((hourUtc, metrics));
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<DashboardMetricSample>> GetMetricHistoryAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<DashboardMetricSample>>([]);

        public Task<IReadOnlyList<DashboardRegionalHazard>> GetHazardsAsync(DateTime nowUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<DashboardRegionalHazard>>([]);

        public Task<IReadOnlyList<DailyThreatScoreEntry>> GetThreatTrendsAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<DailyThreatScoreEntry>>([]);

        public Task<DashboardBriefSnapshot?> GetBriefsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<DashboardBriefSnapshot?>(new DashboardBriefSnapshot(
                "shift summary", DateTime.UtcNow,
                "global 🚨", DateTime.UtcNow,
                "AI failed to process batch.", DateTime.UtcNow,
                "unified 🚨", DateTime.UtcNow));

        public Task<bool> SaveUnifiedBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) =>
            Task.FromResult(true);

        public Task<bool> SaveGlobalBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) =>
            Task.FromResult(true);

        public Task<bool> SaveInternalBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) =>
            Task.FromResult(true);
    }
}
