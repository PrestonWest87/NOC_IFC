using System.Globalization;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Resources;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

public sealed class RssSettingsCommands(IRssSettingsStore settings)
{
    public Task<RssSettingsCatalog> GetAsync(CancellationToken cancellationToken) =>
        settings.GetCatalogAsync(cancellationToken);

    public Task AddBulkKeywordsAsync(string rawText, CancellationToken cancellationToken)
    {
        var keywords = new List<KeywordDirectoryEntry>();
        foreach (var line in rawText.Split('\n'))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }
            var parts = line.Split(',');
            var word = parts[0].Trim().ToLowerInvariant();
            var rawWeight = parts.Length > 1 ? parts[1].Trim() : "10";
            var weight = int.TryParse(rawWeight, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
                && parsed is >= 1 and <= 100
                    ? parsed
                    : 10;
            keywords.Add(new KeywordDirectoryEntry(0, word, weight));
        }
        return settings.AddKeywordsAsync(keywords, cancellationToken);
    }

    public Task AddBulkFeedsAsync(string rawText, CancellationToken cancellationToken)
    {
        var feeds = new List<FeedSourceEntry>();
        foreach (var line in rawText.Split('\n'))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }
            var parts = line.Split(',');
            feeds.Add(new FeedSourceEntry(
                0,
                parts[0].Trim(),
                parts.Length > 1 ? parts[1].Trim() : "New Feed",
                true,
                parts.Length > 2 && parts[2].Trim().Length > 0 ? NormalizeReliabilityTier(parts[2]) : null));
        }
        return settings.AddFeedsAsync(feeds, cancellationToken);
    }

    private const int MaxImportRows = 5000;

    /// <summary>
    /// Adds keywords from a <c>word,weight</c> CSV and updates the weight of words that already exist; nothing is deleted.
    /// Words are lower-cased like the bulk add; a blank weight is 10, and anything else must be a whole number from 1 to 100.
    /// </summary>
    public async Task<ResourceImportResult> ImportKeywordsCsvAsync(string csvText, CancellationToken cancellationToken)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var (rows, _) = CsvRecordParser.ReadTable(csvText, "Keywords",
            new Dictionary<string, string>(StringComparer.Ordinal) { ["word"] = "word", ["keyword"] = "word", ["weight"] = "weight" },
            ["word"],
            row =>
            {
                var word = (row.GetValueOrDefault("word") ?? "").Trim().ToLowerInvariant();
                if (word.Length is 0 or > 128) throw new ArgumentException("word is required and must be at most 128 characters.");
                if (!seen.Add(word)) throw new ArgumentException($"word '{word}' appears more than once.");
                var rawWeight = (row.GetValueOrDefault("weight") ?? "").Trim();
                var weight = rawWeight.Length == 0 ? 10
                    : int.TryParse(rawWeight, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) && parsed is >= 1 and <= 100 ? parsed
                    : throw new ArgumentException("weight must be a whole number from 1 to 100.");
                return new KeywordDirectoryEntry(0, word, weight);
            },
            MaxImportRows);
        var added = await settings.UpsertKeywordsAsync(rows, cancellationToken);
        return new ResourceImportResult(rows.Count, added, rows.Count - added);
    }

    /// <summary>Adds feeds from a legacy <c>url,name</c> or tiered CSV; an omitted tier preserves an existing URL's value.</summary>
    public async Task<ResourceImportResult> ImportFeedsCsvAsync(string csvText, CancellationToken cancellationToken)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var (rows, _) = CsvRecordParser.ReadTable(csvText, "Feeds",
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["url"] = "url", ["name"] = "name", ["reliability_tier"] = "reliability_tier",
            },
            ["url"],
            row =>
            {
                var url = (row.GetValueOrDefault("url") ?? "").Trim();
                if (url.Length > 2048
                    || !Uri.TryCreate(url, UriKind.Absolute, out var parsed)
                    || parsed.Scheme is not ("http" or "https")
                    || parsed.UserInfo.Length > 0)
                {
                    throw new ArgumentException("url must be an HTTP(S) address without credentials.");
                }
                if (!seen.Add(url)) throw new ArgumentException($"url {url} appears more than once.");
                var name = (row.GetValueOrDefault("name") ?? "").Trim();
                if (name.Length > 256) throw new ArgumentException("name must be at most 256 characters.");
                var tierText = (row.GetValueOrDefault("reliability_tier") ?? "").Trim();
                var tier = tierText.Length == 0 ? null : NormalizeReliabilityTier(tierText);
                return new FeedSourceEntry(0, url, name.Length == 0 ? "New Feed" : name, true, tier);
            },
            MaxImportRows);
        var added = await settings.UpsertFeedsAsync(rows, cancellationToken);
        return new ResourceImportResult(rows.Count, added, rows.Count - added);
    }

    public async Task<KeywordDirectoryEntry> UpdateKeywordWeightAsync(
        int keywordId,
        int weight,
        CancellationToken cancellationToken)
    {
        if (weight is < 1 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(weight), "weight must be between 1 and 100.");
        }
        return await settings.UpdateKeywordWeightAsync(keywordId, weight, cancellationToken)
            ?? throw new KeyNotFoundException($"Keyword with id {keywordId} not found.");
    }

    public Task DeleteKeywordAsync(int keywordId, CancellationToken cancellationToken) =>
        settings.DeleteKeywordAsync(keywordId, cancellationToken);

    public Task DeleteFeedAsync(int feedId, CancellationToken cancellationToken) =>
        settings.DeleteFeedAsync(feedId, cancellationToken);

    public async Task<FeedSourceEntry> UpdateFeedReliabilityTierAsync(
        int feedId,
        string? reliabilityTier,
        CancellationToken cancellationToken)
    {
        if (feedId <= 0) throw new ArgumentOutOfRangeException(nameof(feedId), "feed_id must be positive.");
        var tier = NormalizeReliabilityTier(reliabilityTier ?? "");
        return await settings.UpdateFeedReliabilityTierAsync(feedId, tier, cancellationToken)
            ?? throw new KeyNotFoundException($"Feed with id {feedId} not found.");
    }

    private static string NormalizeReliabilityTier(string value)
    {
        var normalized = value.Trim().ToLowerInvariant();
        return normalized is "unknown" or "low" or "medium" or "high"
            ? normalized
            : throw new ArgumentException("reliability_tier must be unknown, low, medium, or high.");
    }
}
