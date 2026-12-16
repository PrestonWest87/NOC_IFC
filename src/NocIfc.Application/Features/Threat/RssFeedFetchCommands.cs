using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

public sealed record RssFeedFetchOutcome(int AddedCount, int FailedFeeds, int GroupedEvents);

public sealed class RssFeedFetchCommands(
    IRssSettingsStore settings,
    IRssFeedClient feedClient,
    IRssIngestionStore articles,
    IThreatSourceSyncStore? sourceSync = null,
    Func<ArticleScoringInput, ArticleScoringResult>? articleScorer = null)
{
    private const int FetchChunkSize = 5;
    private const int MaxFeedBytes = 8 * 1024 * 1024;

    public async Task<RssFeedFetchOutcome> ExecuteAsync(CancellationToken cancellationToken)
    {
        var catalog = await settings.GetCatalogAsync(cancellationToken);
        var feeds = catalog.Feeds.Where(feed => feed.IsActive == true).ToArray();
        if (feeds.Length == 0) return new RssFeedFetchOutcome(0, 0, 0);

        var now = DateTime.UtcNow;
        var knownLinks = (await articles.GetRecentLinksAsync(now.AddDays(-7), cancellationToken))
            .ToHashSet(StringComparer.Ordinal);
        var sourceStates = sourceSync is null
            ? new Dictionary<string, ThreatSourceSyncState>(StringComparer.Ordinal)
            : (await sourceSync.GetAllAsync(cancellationToken)).ToDictionary(state => state.SourceKey, StringComparer.Ordinal);
        var weights = catalog.Keywords.OrderBy(keyword => keyword.Id)
            .Where(keyword => !string.IsNullOrEmpty(keyword.Word))
            .Select(keyword => new KeywordWeight(keyword.Word, keyword.Weight ?? 0))
            .ToArray();
        var added = 0;
        var failedFeeds = 0;

        foreach (var chunk in feeds.Chunk(FetchChunkSize))
        {
            var downloads = await Task.WhenAll(chunk.Select(async feed =>
            {
                var stopwatch = Stopwatch.StartNew();
                try
                {
                    var content = await feedClient.FetchAsync(feed.Url, cancellationToken);
                    stopwatch.Stop();
                    return (Feed: feed, Content: content, FailureKind: content is null ? ThreatSourceFailureKinds.Provider : null,
                        DurationMs: (int)Math.Min(stopwatch.ElapsedMilliseconds, int.MaxValue));
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    stopwatch.Stop();
                    return (Feed: feed, Content: (byte[]?)null, FailureKind: ThreatSourceFailureKinds.Transport,
                        DurationMs: (int)Math.Min(stopwatch.ElapsedMilliseconds, int.MaxValue));
                }
            }));
            foreach (var download in downloads)
            {
                if (download.Content is null)
                {
                    failedFeeds++;
                    await RecordFailureAsync(download.Feed, sourceStates.GetValueOrDefault(ThreatSourceKeys.RssFeed(download.Feed.Id)),
                        download.FailureKind ?? ThreatSourceFailureKinds.Provider, download.DurationMs, cancellationToken);
                    continue;
                }
                RssFeedParseResult parsed;
                try
                {
                    parsed = ParseAndScore(download.Feed, download.Content, knownLinks, weights, now, articleScorer ?? ArticleScorer.Score);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    failedFeeds++;
                    await RecordFailureAsync(download.Feed, sourceStates.GetValueOrDefault(ThreatSourceKeys.RssFeed(download.Feed.Id)),
                        ThreatSourceFailureKinds.Parse, download.DurationMs, cancellationToken);
                    continue;
                }
                var feedAdded = 0;
                if (parsed.Candidates.Count > 0)
                {
                    feedAdded = await articles.InsertArticlesAsync(parsed.Candidates, cancellationToken);
                    added += feedAdded;
                    foreach (var candidate in parsed.Candidates) knownLinks.Add(candidate.Link);
                }
                await RecordSuccessAsync(download.Feed, parsed.ItemsSeen, feedAdded, download.DurationMs, sourceStates, cancellationToken);
            }
            if (chunk.Length == FetchChunkSize && feeds.Length > FetchChunkSize)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(100), cancellationToken);
            }
        }

        var groupedEvents = await articles.AssignStoryGroupsAsync(DateTime.UtcNow.AddDays(-30), cancellationToken);
        return new RssFeedFetchOutcome(added, failedFeeds, groupedEvents);
    }

    private static RssFeedParseResult ParseAndScore(
        FeedSourceEntry feed,
        byte[] content,
        IReadOnlySet<string> knownLinks,
        IReadOnlyList<KeywordWeight> weights,
        DateTime assessedAtUtc,
        Func<ArticleScoringInput, ArticleScoringResult> scoreArticle)
    {
        if (content.Length > MaxFeedBytes) throw new InvalidDataException("RSS feed exceeded the 8 MB response limit.");
        using var stream = new MemoryStream(content);
        using var reader = XmlReader.Create(stream, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaxFeedBytes,
        });
        var document = XDocument.Load(reader);
        var candidates = new List<RssArticleIngestCandidate>();
        var seenInFeed = new HashSet<string>(StringComparer.Ordinal);
        var itemsSeen = 0;
        foreach (var entry in document.Descendants().Where(element =>
                     element.Name.LocalName is "item" or "entry"))
        {
            itemsSeen++;
            var link = ReadLink(entry);
            if (string.IsNullOrEmpty(link) || knownLinks.Contains(link) || !seenInFeed.Add(link)) continue;
            // Feed markup is stored and shown as plain text.
            var title = FeedText.ToPlainText(ChildValue(entry, "title")) ?? "";
            var summary = FeedText.ToPlainText(FirstChildValue(entry, "summary", "description", "content", "encoded")) ?? "";
            var text = $"{title} {summary}";
            var publishedAt = ReadPublishedDate(entry);
            var category = "General";
            ArticleScoreAssessment assessment;
            IReadOnlyList<string> keywords;
            try
            {
                category = ArticleCategorizer.CategorizeText(text);
                var scored = scoreArticle(new ArticleScoringInput(
                    title, summary, link, publishedAt, category,
                    feed.ReliabilityTier ?? "unknown", weights, assessedAtUtc));
                assessment = scored.Assessment;
                keywords = scored.KeywordsFound;
            }
            catch (Exception)
            {
                assessment = new ArticleScoreAssessment(null, 0, null, null, ArticleScoreStatuses.Unscored,
                    ArticleScoreConfidenceLevels.Unknown, "unknown", null, null, []);
                keywords = [];
            }
            var iocs = assessment.Status == ArticleScoreStatuses.Scored
                && assessment.PriorityBand is (ArticleScoreBands.High or ArticleScoreBands.Critical)
                && category.StartsWith("Cyber", StringComparison.Ordinal)
                    ? EnterpriseIocExtractor.Extract(text)
                    : [];
            candidates.Add(new RssArticleIngestCandidate(
                title,
                link,
                summary,
                feed.Name ?? "Unknown Feed",
                publishedAt,
                category,
                keywords,
                iocs,
                assessment));
        }
        return new RssFeedParseResult(itemsSeen, candidates);
    }

    private static string? ReadLink(XElement entry)
    {
        var links = entry.Elements().Where(element =>
            element.Name.LocalName.Equals("link", StringComparison.OrdinalIgnoreCase)).ToArray();
        var alternate = links.FirstOrDefault(element =>
            string.Equals((string?)element.Attribute("rel"), "alternate", StringComparison.OrdinalIgnoreCase));
        var selected = alternate ?? links.FirstOrDefault();
        return (string?)selected?.Attribute("href") ?? selected?.Value;
    }

    private static string? ChildValue(XElement element, string name) =>
        element.Elements().FirstOrDefault(child =>
            child.Name.LocalName.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value;

    private static string? FirstChildValue(XElement element, params string[] names)
    {
        foreach (var name in names)
        {
            if (ChildValue(element, name) is { } value) return value;
        }
        return null;
    }

    private static DateTime? ReadPublishedDate(XElement entry)
    {
        var value = FirstChildValue(entry, "published", "updated", "pubDate", "date");
        return DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed)
            ? DateTime.SpecifyKind(parsed.UtcDateTime, DateTimeKind.Unspecified)
            : null;
    }

    private async Task RecordFailureAsync(
        FeedSourceEntry feed,
        ThreatSourceSyncState? previous,
        string failureKind,
        int durationMs,
        CancellationToken cancellationToken)
    {
        if (sourceSync is null) return;
        var attemptedAt = DateTime.UtcNow;
        var state = new ThreatSourceSyncState(
            ThreatSourceKeys.RssFeed(feed.Id), ThreatSourceKinds.RssFeed, attemptedAt,
            previous?.LastSuccessAt, failureKind, null, durationMs, null, null);
        await sourceSync.UpsertAsync(state, cancellationToken);
    }

    private async Task RecordSuccessAsync(
        FeedSourceEntry feed,
        int itemsSeen,
        int itemsAdded,
        int durationMs,
        IDictionary<string, ThreatSourceSyncState> states,
        CancellationToken cancellationToken)
    {
        if (sourceSync is null) return;
        var completedAt = DateTime.UtcNow;
        var state = new ThreatSourceSyncState(
            ThreatSourceKeys.RssFeed(feed.Id), ThreatSourceKinds.RssFeed, completedAt, completedAt,
            null, null, durationMs, itemsSeen, itemsAdded);
        await sourceSync.UpsertAsync(state, cancellationToken);
        states[state.SourceKey] = state;
    }

    private sealed record RssFeedParseResult(int ItemsSeen, IReadOnlyList<RssArticleIngestCandidate> Candidates);
}
