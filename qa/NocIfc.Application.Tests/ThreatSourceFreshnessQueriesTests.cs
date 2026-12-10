using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class ThreatSourceFreshnessQueriesTests
{
    private static readonly DateTime NowUtc = new(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc);
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);
    private readonly ThreatSourceFreshnessQueries _queries = new();

    [Fact]
    public void Missing_source_is_unknown_and_disabled_source_is_disabled()
    {
        Assert.Equal(ThreatSourceFreshnessStatuses.Unknown,
            _queries.Classify(null, isEnabled: true, Interval, NowUtc));
        Assert.Equal(ThreatSourceFreshnessStatuses.Disabled,
            _queries.Classify(null, isEnabled: false, jobInterval: null, NowUtc));
    }

    [Fact]
    public void Failed_first_poll_is_error_but_unattempted_state_is_unknown()
    {
        Assert.Equal(ThreatSourceFreshnessStatuses.Error,
            _queries.Classify(State(lastSuccess: null, failure: ThreatSourceFailureKinds.Http), true, Interval, NowUtc));
        Assert.Equal(ThreatSourceFreshnessStatuses.Unknown,
            _queries.Classify(State(lastSuccess: null), true, Interval, NowUtc));
    }

    [Fact]
    public void Successful_empty_poll_is_distinct_from_current_with_items()
    {
        Assert.Equal(ThreatSourceFreshnessStatuses.Empty,
            _queries.Classify(State(NowUtc.AddMinutes(-1), itemsSeen: 0), true, Interval, NowUtc));
        Assert.Equal(ThreatSourceFreshnessStatuses.Current,
            _queries.Classify(State(NowUtc.AddMinutes(-1), itemsSeen: 2), true, Interval, NowUtc));
        Assert.Equal(ThreatSourceFreshnessStatuses.Current,
            _queries.Classify(State(NowUtc.AddMinutes(-1), itemsSeen: null), true, Interval, NowUtc));
    }

    [Fact]
    public void Recent_last_good_data_is_degraded_after_failure_and_stale_after_two_intervals()
    {
        var degraded = State(
            NowUtc.AddMinutes(-4),
            failure: ThreatSourceFailureKinds.Timeout,
            lastAttempt: NowUtc.AddMinutes(-1));
        Assert.Equal(ThreatSourceFreshnessStatuses.Degraded,
            _queries.Classify(degraded, true, Interval, NowUtc));

        var exactlyAtStaleBoundary = State(NowUtc.AddMinutes(-10));
        Assert.Equal(ThreatSourceFreshnessStatuses.Current,
            _queries.Classify(exactlyAtStaleBoundary, true, Interval, NowUtc));

        var staleAfterBoundary = State(
            NowUtc.AddMinutes(-11),
            failure: ThreatSourceFailureKinds.Timeout,
            lastAttempt: NowUtc.AddMinutes(-1));
        Assert.Equal(ThreatSourceFreshnessStatuses.Stale,
            _queries.Classify(staleAfterBoundary, true, Interval, NowUtc));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Enabled_source_requires_a_positive_interval(int intervalMinutes)
    {
        Assert.Throws<System.ArgumentOutOfRangeException>(() => _queries.Classify(
            State(NowUtc), true, TimeSpan.FromMinutes(intervalMinutes), NowUtc));
    }

    private static ThreatSourceSyncState State(
        DateTime? lastSuccess,
        int? itemsSeen = 1,
        string? failure = null,
        DateTime? lastAttempt = null) => new(
            "rss:1",
            ThreatSourceKinds.RssFeed,
            lastAttempt ?? lastSuccess ?? NowUtc,
            lastSuccess,
            failure,
            failure is null ? null : 503,
            12,
            itemsSeen,
            1);
}
