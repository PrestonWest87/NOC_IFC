using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class RssSettingsCommandsTests
{
    [Fact]
    public async Task ParsesBulkListsAndValidatesKeywordWeightEdits()
    {
        var store = new StubStore();
        var commands = new RssSettingsCommands(store);

        await commands.AddBulkKeywordsAsync("Router, 50\nMalware, 0\nNo Weight\n", CancellationToken.None);
        await commands.AddBulkFeedsAsync("https://feeds.example/rss,Example Feed\nhttps://other.example/rss\n", CancellationToken.None);

        Assert.Equal(new (string Word, int? Weight)[] { ("router", 50), ("malware", 10), ("no weight", 10) },
            store.AddedKeywords.Select(keyword => (keyword.Word, keyword.Weight)));
        Assert.Equal(new (string? Url, string? Name)[] { ("https://feeds.example/rss", "Example Feed"), ("https://other.example/rss", "New Feed") },
            store.AddedFeeds.Select(feed => (feed.Url, feed.Name)));

        var updated = await commands.UpdateKeywordWeightAsync(4, 35, CancellationToken.None);
        Assert.Equal((int?)35, updated.Weight);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            commands.UpdateKeywordWeightAsync(4, 101, CancellationToken.None));
        await Assert.ThrowsAsync<KeyNotFoundException>(() =>
            commands.UpdateKeywordWeightAsync(404, 10, CancellationToken.None));
    }

    [Fact]
    public async Task ImportsKeywordAndFeedCsvAsUpsertsAndRejectsBadRows()
    {
        var store = new StubStore();
        var commands = new RssSettingsCommands(store);

        var keywords = await commands.ImportKeywordsCsvAsync("\ufeffWord,Weight\nRouter,50\n\"Zero Day\",\nmalware,90\n", CancellationToken.None);
        Assert.Equal((3, 1, 2), (keywords.ImportedRows, keywords.Added, keywords.Updated));
        Assert.Equal(new (string Word, int? Weight)[] { ("router", 50), ("zero day", 10), ("malware", 90) },
            store.UpsertedKeywords.Select(keyword => (keyword.Word, keyword.Weight)));

        var feeds = await commands.ImportFeedsCsvAsync("url,name\nhttps://feeds.example/rss,\"Example, Inc.\"\nhttps://other.example/rss,\n", CancellationToken.None);
        Assert.Equal(2, feeds.ImportedRows);
        Assert.Equal(new (string? Url, string? Name)[] { ("https://feeds.example/rss", "Example, Inc."), ("https://other.example/rss", "New Feed") },
            store.UpsertedFeeds.Select(feed => (feed.Url, feed.Name)));

        var badWeight = await Assert.ThrowsAsync<ArgumentException>(() => commands.ImportKeywordsCsvAsync("word,weight\nrouter,101\n", CancellationToken.None));
        Assert.Contains("row 2", badWeight.Message, StringComparison.Ordinal);
        await Assert.ThrowsAsync<ArgumentException>(() => commands.ImportKeywordsCsvAsync("word\nrouter\nRouter\n", CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.ImportKeywordsCsvAsync("weight\n10\n", CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.ImportFeedsCsvAsync("url\nftp://feeds.example/rss\n", CancellationToken.None));
        Assert.Equal(3, store.UpsertedKeywords.Count);
    }

    private sealed class StubStore : IRssSettingsStore
    {
        public List<KeywordDirectoryEntry> UpsertedKeywords { get; } = [];
        public List<FeedSourceEntry> UpsertedFeeds { get; } = [];

        public Task<int> UpsertKeywordsAsync(IReadOnlyList<KeywordDirectoryEntry> keywords, CancellationToken cancellationToken)
        {
            UpsertedKeywords.AddRange(keywords);
            return Task.FromResult(keywords.Count(keyword => keyword.Word == "zero day"));
        }

        public Task<int> UpsertFeedsAsync(IReadOnlyList<FeedSourceEntry> feeds, CancellationToken cancellationToken)
        {
            UpsertedFeeds.AddRange(feeds);
            return Task.FromResult(feeds.Count);
        }

        public List<KeywordDirectoryEntry> AddedKeywords { get; } = [];
        public List<FeedSourceEntry> AddedFeeds { get; } = [];

        public Task<RssSettingsCatalog> GetCatalogAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new RssSettingsCatalog([], []));

        public Task AddKeywordsAsync(IReadOnlyList<KeywordDirectoryEntry> keywords, CancellationToken cancellationToken)
        {
            AddedKeywords.AddRange(keywords);
            return Task.CompletedTask;
        }

        public Task AddFeedsAsync(IReadOnlyList<FeedSourceEntry> feeds, CancellationToken cancellationToken)
        {
            AddedFeeds.AddRange(feeds);
            return Task.CompletedTask;
        }

        public Task<KeywordDirectoryEntry?> UpdateKeywordWeightAsync(int keywordId, int weight, CancellationToken cancellationToken) =>
            Task.FromResult<KeywordDirectoryEntry?>(keywordId == 4 ? new KeywordDirectoryEntry(4, "router", weight) : null);

        public Task DeleteKeywordAsync(int keywordId, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task DeleteFeedAsync(int feedId, CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
