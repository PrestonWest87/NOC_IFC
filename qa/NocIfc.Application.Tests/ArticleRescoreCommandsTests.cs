using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class ArticleRescoreCommandsTests
{
    [Fact]
    public async Task DryRunReportsCandidatesWithoutWriting()
    {
        var store = new MemoryRescoreStore([Candidate(1, score: 72), Candidate(2, scoreStatus: ArticleScoreStatuses.Unscored)]);
        var result = await Commands(store).DryRunAsync(CancellationToken.None);

        Assert.Equal(2, result.CandidateCount);
        Assert.Equal(1, result.LegacyScoreCount);
        Assert.Equal(1, result.LegacyStatusCount);
        Assert.Equal(1, result.UnscoredCount);
        Assert.Empty(store.BatchSizes);
        Assert.Equal(0, store.AppliedRows);
    }

    [Fact]
    public async Task ApplyUsesHundredRowBatchesAndPreservesLegacyBoostAndArticleFields()
    {
        var rows = Enumerable.Range(1, 205).Select(id => Candidate(id)).ToArray();
        rows[0] = Candidate(1, score: 85, manualBoost: 15, source: "Reviewed Feed", isPinned: true, storyGroup: "existing-group");
        rows[1] = Candidate(2, score: 95, legacyScore: 44, source: "Renamed Feed");
        var store = new MemoryRescoreStore(rows);

        var result = await Commands(store).ApplyAsync(true, CancellationToken.None);

        Assert.Equal(new[] { 100, 100, 5 }, store.BatchSizes);
        Assert.Equal(205, result.ProcessedCount);
        Assert.Equal(205, result.ScoredCount);
        Assert.Equal(0, result.RemainingCount);

        var boosted = store.Rows.Single(row => row.Id == 1);
        Assert.Equal(85, boosted.LegacyScore);
        Assert.Equal(15, boosted.ManualScoreBoost);
        Assert.True(boosted.IsPinned);
        Assert.Equal("existing-group", boosted.StoryGroup);
        Assert.Equal("[\"original-keyword\"]", boosted.KeywordsFoundJson);
        Assert.Equal("Reviewed Feed", boosted.Source);
        Assert.Equal(ArticleScoreStatuses.Scored, boosted.ScoreStatus);
        Assert.Equal(ArticleScorer.MethodVersion, boosted.ScoreMethodVersion);
        Assert.NotNull(boosted.ScoreAssessedAt);
        Assert.Contains("\"sourceQuality\":\"high\"", boosted.ScoreDetailsJson ?? "", StringComparison.Ordinal);
        Assert.InRange(boosted.Score!.Value, boosted.ScoreBase!.Value, 100);
        Assert.Equal("CISA confirms actively exploited CVE-2026-1234 in a utility SCADA gateway", boosted.Title);
        Assert.Equal("Authorities report the affected control center and outage impact.", boosted.Summary);
        Assert.Equal("https://publisher.example.test/1", boosted.Link);
        Assert.Equal("ICS/OT & SCADA", boosted.Category);

        var unknown = store.Rows.Single(row => row.Id == 2);
        Assert.Equal(44, unknown.LegacyScore);
        Assert.Equal(ArticleScoreStatuses.Scored, unknown.ScoreStatus);
        Assert.Contains("\"sourceQuality\":\"unknown\"", unknown.ScoreDetailsJson ?? "", StringComparison.Ordinal);
    }

    [Fact]
    public async Task InterruptedApplyResumesOnlyRowsNotAlreadyAtCurrentMethodVersion()
    {
        var store = new MemoryRescoreStore(Enumerable.Range(1, 150).Select(id => Candidate(id)).ToArray())
        {
            FailOnApplyNumber = 2,
        };
        var command = Commands(store);

        await Assert.ThrowsAsync<IOException>(() => command.ApplyAsync(true, CancellationToken.None));
        Assert.Equal(100, store.Rows.Count(row => row.ScoreMethodVersion == ArticleScorer.MethodVersion));

        store.FailOnApplyNumber = null;
        var resumed = await command.ApplyAsync(true, CancellationToken.None);
        Assert.Equal(50, resumed.ProcessedCount);
        Assert.Equal(0, resumed.RemainingCount);
        Assert.Equal(150, store.Rows.Count(row => row.ScoreMethodVersion == ArticleScorer.MethodVersion));
    }

    [Fact]
    public async Task UnscoredRowsStayVisibleAndRetryable()
    {
        var store = new MemoryRescoreStore([Candidate(1, title: null, summary: null)]);
        var command = Commands(store);

        var first = await command.ApplyAsync(true, CancellationToken.None);
        var row = Assert.Single(store.Rows);
        Assert.Equal(1, first.UnscoredCount);
        Assert.Equal(ArticleScoreStatuses.Unscored, row.ScoreStatus);
        Assert.Null(row.ScoreMethodVersion);
        Assert.Equal(1, (await command.DryRunAsync(CancellationToken.None)).CandidateCount);
    }

    [Fact]
    public async Task ApplyRequiresExplicitMaintenanceConfirmation()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() => Commands(new MemoryRescoreStore([]))
            .ApplyAsync(false, CancellationToken.None));
    }

    private static ArticleRescoreCommands Commands(MemoryRescoreStore store) => new(
        store,
        new StubRssSettingsStore(new RssSettingsCatalog([], [
            new FeedSourceEntry(1, "https://feeds.example.test/rss", "Reviewed Feed", true, "high"),
        ])));

    private static ArticleRescoreCandidate Candidate(
        int id,
        string? title = "CISA confirms actively exploited CVE-2026-1234 in a utility SCADA gateway",
        string? summary = "Authorities report the affected control center and outage impact.",
        double? score = null,
        double? legacyScore = null,
        int manualBoost = 0,
        string? source = "Reviewed Feed",
        bool? isPinned = false,
        string? storyGroup = "preserved-group",
        string scoreStatus = ArticleScoreStatuses.Legacy) => new(
        id, title, summary, $"https://publisher.example.test/{id}", DateTime.UtcNow.AddHours(-2),
        source, "ICS/OT & SCADA", "[\"original-keyword\"]", isPinned, storyGroup,
        score, null, manualBoost, legacyScore, scoreStatus, null, null, null);

    private sealed class StubRssSettingsStore(RssSettingsCatalog catalog) : IRssSettingsStore
    {
        public Task<RssSettingsCatalog> GetCatalogAsync(CancellationToken cancellationToken) => Task.FromResult(catalog);
        public Task AddKeywordsAsync(IReadOnlyList<KeywordDirectoryEntry> keywords, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task AddFeedsAsync(IReadOnlyList<FeedSourceEntry> feeds, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task<int> UpsertKeywordsAsync(IReadOnlyList<KeywordDirectoryEntry> keywords, CancellationToken cancellationToken) => Task.FromResult(0);
        public Task<int> UpsertFeedsAsync(IReadOnlyList<FeedSourceEntry> feeds, CancellationToken cancellationToken) => Task.FromResult(0);
        public Task<KeywordDirectoryEntry?> UpdateKeywordWeightAsync(int keywordId, int weight, CancellationToken cancellationToken) => Task.FromResult<KeywordDirectoryEntry?>(null);
        public Task<FeedSourceEntry?> UpdateFeedReliabilityTierAsync(int feedId, string reliabilityTier, CancellationToken cancellationToken) => Task.FromResult<FeedSourceEntry?>(null);
        public Task DeleteKeywordAsync(int keywordId, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task DeleteFeedAsync(int feedId, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class MemoryRescoreStore(IReadOnlyList<ArticleRescoreCandidate> candidates) : IArticleRescoreStore
    {
        public List<ArticleRescoreCandidate> Rows { get; } = [.. candidates];
        public List<int> BatchSizes { get; } = [];
        public int AppliedRows { get; private set; }
        public int? FailOnApplyNumber { get; set; }
        private int _applyCount;

        public Task<ArticleRescoreCounts> GetRescoreCountsAsync(int methodVersion, CancellationToken cancellationToken)
        {
            var pending = Rows.Where(row => row.ScoreMethodVersion is null || row.ScoreMethodVersion < methodVersion).ToArray();
            return Task.FromResult(new ArticleRescoreCounts(
                pending.Length,
                pending.Count(row => row.LegacyScore is not null || row.Score is not null),
                pending.Count(row => row.ScoreStatus == ArticleScoreStatuses.Legacy),
                pending.Count(row => row.ScoreStatus == ArticleScoreStatuses.Unscored)));
        }

        public Task<IReadOnlyList<ArticleRescoreCandidate>> GetRescoreBatchAsync(
            int afterId, int methodVersion, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<ArticleRescoreCandidate>>(Rows
                .Where(row => row.Id > afterId && (row.ScoreMethodVersion is null || row.ScoreMethodVersion < methodVersion))
                .OrderBy(row => row.Id)
                .Take(limit)
                .ToArray());

        public Task ApplyRescoreBatchAsync(IReadOnlyList<ArticleRescoreUpdate> updates, CancellationToken cancellationToken)
        {
            _applyCount++;
            if (FailOnApplyNumber == _applyCount) throw new IOException("Simulated interrupted batch.");
            BatchSizes.Add(updates.Count);
            foreach (var update in updates)
            {
                var index = Rows.FindIndex(row => row.Id == update.Id);
                Assert.NotEqual(-1, index);
                var existing = Rows[index];
                Rows[index] = existing with
                {
                    ScoreBase = update.ScoreBase,
                    Score = update.Score,
                    LegacyScore = existing.LegacyScore ?? update.LegacyScore,
                    ScoreStatus = update.ScoreStatus,
                    ScoreMethodVersion = update.ScoreMethodVersion,
                    ScoreAssessedAt = update.ScoreAssessedAt,
                    ScoreDetailsJson = update.ScoreDetailsJson,
                };
            }
            AppliedRows += updates.Count;
            return Task.CompletedTask;
        }
    }
}
