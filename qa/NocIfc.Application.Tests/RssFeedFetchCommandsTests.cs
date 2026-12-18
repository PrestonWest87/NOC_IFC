using System.Globalization;
using System.Text;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class RssFeedFetchCommandsTests
{
    [Fact]
    public async Task FetchesOnlyActiveFeedsSkipsKnownLinksAndScoresExtractsAndPersistsNewArticles()
    {
        var published = DateTimeOffset.UtcNow.ToString("r", CultureInfo.InvariantCulture);
        var feed = Encoding.UTF8.GetBytes($"""
            <rss><channel>
              <item><title>Ransomware gang exploits CVE-2026-12345</title><link>https://source.example.test/new</link><description>Attack at 1.2.3.4</description><pubDate>{published}</pubDate></item>
              <item><title>Known article</title><link>https://source.example.test/known</link></item>
              <item><title>Duplicate in feed</title><link>https://source.example.test/new</link></item>
            </channel></rss>
            """);
        var settings = new StubRssSettingsStore(new RssSettingsCatalog(
            [new KeywordDirectoryEntry(2, "ransomware", 90), new KeywordDirectoryEntry(1, "cve", 70)],
            [
                new FeedSourceEntry(1, "https://source.example.test/feed", "Threat Feed", true, "high"),
                new FeedSourceEntry(2, "https://failed.example.test/feed", "Failed Feed", true),
                new FeedSourceEntry(3, "https://inactive.example.test/feed", "Inactive Feed", false),
                new FeedSourceEntry(4, "https://second.example.test/feed", "Second Feed", true),
            ]));
        var client = new StubFeedClient(new Dictionary<string, byte[]?>(StringComparer.Ordinal)
        {
            ["https://source.example.test/feed"] = feed,
            ["https://failed.example.test/feed"] = null,
            ["https://second.example.test/feed"] = Encoding.UTF8.GetBytes(
                "<rss><channel><item><title>Second <![CDATA[<b>article</b>]]></title><link>https://second.example.test/new</link><description><![CDATA[<p>Patch&nbsp;<a href=\"x\">now</a></p><script>alert(1)</script>]]></description></item></channel></rss>"),
        });
        var store = new StubIngestionStore(["https://source.example.test/known"]);
        var sourceSync = new StubSourceSyncStore();

        var result = await new RssFeedFetchCommands(settings, client, store, sourceSync).ExecuteAsync(CancellationToken.None);

        Assert.Equal(2, result.AddedCount);
        Assert.Equal(1, result.FailedFeeds);
        Assert.Equal(0, result.GroupedEvents);
        Assert.Equal(new[]
        {
            "https://source.example.test/feed",
            "https://failed.example.test/feed",
            "https://second.example.test/feed",
        }, client.RequestedUrls);
        Assert.Equal(new[] { 1, 1 }, store.InsertBatchSizes);
        var article = Assert.Single(store.Inserted, item => item.Link == "https://source.example.test/new");
        Assert.Equal("Threat Feed", article.Source);
        Assert.Equal("https://source.example.test/new", article.Link);
        Assert.InRange(article.ScoreAssessment.AutomatedScore!.Value, 50, 79);
        Assert.Equal(ArticleScoreStatuses.Scored, article.ScoreAssessment.Status);
        Assert.Equal(ArticleScoreBands.High, article.ScoreAssessment.PriorityBand);
        Assert.Equal("high", article.ScoreAssessment.SourceQuality);
        Assert.Equal("Cyber: Exploits & Vulns", article.Category);
        Assert.Equal(new[] { "cve", "ransomware" }, article.KeywordsFound);
        Assert.Contains(article.Iocs, ioc => ioc.Type == "CVE" && ioc.Indicator == "CVE-2026-12345");
        Assert.Contains(article.Iocs, ioc => ioc.Type == "IPv4" && ioc.Indicator == "1.2.3.4");
        var second = Assert.Single(store.Inserted, item => item.Link == "https://second.example.test/new");
        Assert.Equal("Second article", second.Title);
        Assert.Equal("Patch now", second.Summary);
        Assert.InRange(store.RecentLinksAfter, DateTime.UtcNow.AddDays(-7).AddSeconds(-2), DateTime.UtcNow.AddDays(-7).AddSeconds(1));
        Assert.InRange(store.GroupAfter, DateTime.UtcNow.AddDays(-30).AddSeconds(-2), DateTime.UtcNow.AddDays(-30).AddSeconds(1));
        Assert.Equal(3, sourceSync.States[ThreatSourceKeys.RssFeed(1)].ItemsSeen);
        Assert.Equal(1, sourceSync.States[ThreatSourceKeys.RssFeed(1)].ItemsAdded);
        Assert.Null(sourceSync.States[ThreatSourceKeys.RssFeed(1)].LastFailureKind);
        Assert.Equal(ThreatSourceFailureKinds.Provider, sourceSync.States[ThreatSourceKeys.RssFeed(2)].LastFailureKind);
        Assert.Null(sourceSync.States[ThreatSourceKeys.RssFeed(2)].LastSuccessAt);
        Assert.DoesNotContain(ThreatSourceKeys.RssFeed(3), sourceSync.States.Keys);
    }

    [Fact]
    public async Task AScoringFailureLeavesThatArticleUnscoredAndKeepsOtherFeedItems()
    {
        var feed = Encoding.UTF8.GetBytes("""
            <rss><channel>
              <item><title>unscorable</title><link>https://feed.example.test/1</link><description>Text</description></item>
              <item><title>CISA confirms actively exploited CVE-2026-1234 in a utility SCADA gateway</title><link>https://feed.example.test/2</link><description>Control center impact</description></item>
            </channel></rss>
            """);
        var settings = new StubRssSettingsStore(new RssSettingsCatalog([], [
            new FeedSourceEntry(1, "https://feed.example.test/rss", "Reviewed Feed", true, "high"),
        ]));
        var client = new StubFeedClient(new Dictionary<string, byte[]?>(StringComparer.Ordinal)
        {
            ["https://feed.example.test/rss"] = feed,
        });
        var store = new StubIngestionStore([]);
        var sourceSync = new StubSourceSyncStore();
        ArticleScoringResult InjectedScorer(ArticleScoringInput input) =>
            input.Title == "unscorable"
                ? throw new InvalidDataException("Synthetic scorer failure.")
                : ArticleScorer.Score(input);

        var outcome = await new RssFeedFetchCommands(settings, client, store, sourceSync, InjectedScorer)
            .ExecuteAsync(CancellationToken.None);

        Assert.Equal(0, outcome.FailedFeeds);
        Assert.Equal(2, outcome.AddedCount);
        Assert.Equal(2, store.Inserted.Count);
        Assert.Equal(ArticleScoreStatuses.Unscored, store.Inserted.Single(article => article.Link.EndsWith("/1", StringComparison.Ordinal)).ScoreAssessment.Status);
        Assert.Equal(ArticleScoreStatuses.Scored, store.Inserted.Single(article => article.Link.EndsWith("/2", StringComparison.Ordinal)).ScoreAssessment.Status);
        var state = sourceSync.States[ThreatSourceKeys.RssFeed(1)];
        Assert.Equal(2, state.ItemsSeen);
        Assert.Equal(2, state.ItemsAdded);
        Assert.Null(state.LastFailureKind);
    }

    private sealed class StubRssSettingsStore(RssSettingsCatalog catalog) : IRssSettingsStore
    {
        public Task<RssSettingsCatalog> GetCatalogAsync(CancellationToken cancellationToken) => Task.FromResult(catalog);
        public Task AddKeywordsAsync(IReadOnlyList<KeywordDirectoryEntry> keywords, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task AddFeedsAsync(IReadOnlyList<FeedSourceEntry> feeds, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task<int> UpsertKeywordsAsync(IReadOnlyList<KeywordDirectoryEntry> keywords, CancellationToken cancellationToken) => Task.FromResult(0);
        public Task<int> UpsertFeedsAsync(IReadOnlyList<FeedSourceEntry> feeds, CancellationToken cancellationToken) => Task.FromResult(0);
        public Task<KeywordDirectoryEntry?> UpdateKeywordWeightAsync(int keywordId, int weight, CancellationToken cancellationToken) =>
            Task.FromResult<KeywordDirectoryEntry?>(null);
        public Task<FeedSourceEntry?> UpdateFeedReliabilityTierAsync(int feedId, string reliabilityTier, CancellationToken cancellationToken) =>
            Task.FromResult<FeedSourceEntry?>(null);
        public Task DeleteKeywordAsync(int keywordId, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task DeleteFeedAsync(int feedId, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubFeedClient(IReadOnlyDictionary<string, byte[]?> feeds) : IRssFeedClient
    {
        public List<string?> RequestedUrls { get; } = [];
        public Task<byte[]?> FetchAsync(string? url, CancellationToken cancellationToken)
        {
            RequestedUrls.Add(url);
            return Task.FromResult(url is not null && feeds.TryGetValue(url, out var content) ? content : null);
        }
    }

    private sealed class StubIngestionStore(IReadOnlyList<string> knownLinks) : IRssIngestionStore
    {
        public IReadOnlyList<RssArticleIngestCandidate> Inserted { get; private set; } = [];
        public List<int> InsertBatchSizes { get; } = [];
        public DateTime RecentLinksAfter { get; private set; }
        public DateTime GroupAfter { get; private set; }
        public Task<IReadOnlyList<string>> GetRecentLinksAsync(DateTime publishedAfterUtc, CancellationToken cancellationToken)
        {
            RecentLinksAfter = publishedAfterUtc;
            return Task.FromResult(knownLinks);
        }
        public Task<int> InsertArticlesAsync(IReadOnlyList<RssArticleIngestCandidate> articles, CancellationToken cancellationToken)
        {
            Inserted = [.. Inserted, .. articles];
            InsertBatchSizes.Add(articles.Count);
            return Task.FromResult(articles.Count);
        }
        public Task<int> AssignStoryGroupsAsync(DateTime publishedAfterUtc, CancellationToken cancellationToken)
        {
            GroupAfter = publishedAfterUtc;
            return Task.FromResult(0);
        }
    }

    private sealed class StubSourceSyncStore : IThreatSourceSyncStore
    {
        public Dictionary<string, ThreatSourceSyncState> States { get; } = new(StringComparer.Ordinal);
        public Task<ThreatSourceSyncState?> GetAsync(string sourceKey, CancellationToken cancellationToken) =>
            Task.FromResult(States.GetValueOrDefault(sourceKey));
        public Task<IReadOnlyList<ThreatSourceSyncState>> GetAllAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<ThreatSourceSyncState>>(States.Values.ToArray());
        public Task UpsertAsync(ThreatSourceSyncState state, CancellationToken cancellationToken)
        {
            States[state.SourceKey] = state;
            return Task.CompletedTask;
        }
    }
}
