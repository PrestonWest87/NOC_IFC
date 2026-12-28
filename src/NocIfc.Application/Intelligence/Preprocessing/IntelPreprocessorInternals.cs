using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace NocIfc.Application.Intelligence.Preprocessing;

internal sealed class IntelWorkingItem
{
    public string Id { get; init; } = string.Empty;
    public RawIntelItem Representative { get; init; } = new();
    public IReadOnlyList<RawIntelItem> Members { get; init; } = Array.Empty<RawIntelItem>();
    public string SourceId => Representative.SourceId;
    public string SourceName => Representative.SourceName;
    public string Domain => Representative.Domain;
    public IReadOnlyList<string> Domains { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> SourceIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> ContributingItemIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> CorroboratingItemIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> SourceUrls { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Tags { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> CveIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> EntityTags { get; init; } = Array.Empty<string>();
    public IReadOnlyList<IntelCorroborationMetadata> CorroborationContributions { get; init; } =
        Array.Empty<IntelCorroborationMetadata>();
    public IReadOnlyList<IReadOnlyDictionary<string, string>> MetadataContributions { get; init; } =
        Array.Empty<IReadOnlyDictionary<string, string>>();
    public IntelCorroborationMetadata Corroboration { get; init; } = new();
    public DateTimeOffset? PublishedAt { get; init; }
    public string OriginalContent { get; init; } = string.Empty;
    public ulong SimHash { get; init; }
    public double? RelevanceScore { get; init; }

    public bool IsOperationalTechnology { get; init; }
    public bool IsHazard { get; init; }
    public bool IsKnownExploitedVulnerability { get; init; }
    public bool IsCloudService { get; init; }

    public List<string> TopicClusterIds { get; } = [];
    public IReadOnlyList<IntelSelectionFloor> SelectionFloors { get; set; } =
        Array.Empty<IntelSelectionFloor>();
    public string CompressedTitle { get; set; } = string.Empty;
    public string CompressedContent { get; set; } = string.Empty;
    public string PromptText { get; set; } = string.Empty;
    public int EstimatedTokens { get; set; }
    public double QueryRelevance { get; set; }
    public int SelectionRank { get; set; }
    public double SelectionScore { get; set; }

    public string Title => Representative.Title;
    public string Summary => Representative.Summary;

    public string TopicText => string.Join(
        '\n',
        Title,
        Summary,
        OriginalContent,
        string.Join(' ', CveIds),
        string.Join(' ', EntityTags),
        string.Join(' ', Tags));
}

internal sealed class IntelTokenEstimator
{
    private readonly Func<string, int>? _counter;

    public IntelTokenEstimator(Func<string, int>? counter)
    {
        _counter = counter;
    }

    public int Count(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return 0;
        }

        var estimate = _counter is null
            ? EstimateUtf8Fallback(text)
            : _counter(text);

        if (estimate < 0)
        {
            throw new InvalidOperationException("The configured token counter returned a negative value.");
        }

        return estimate;
    }

    private static int EstimateUtf8Fallback(string text)
    {
        var byteCount = Encoding.UTF8.GetByteCount(text);
        return (int)Math.Min(int.MaxValue, (byteCount + 3L) / 4L);
    }
}

internal static class IntelStableHash
{
    public static string Short(string value, int hexadecimalCharacters = 16)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        var hex = Convert.ToHexString(hash).ToLowerInvariant();
        return hex[..Math.Clamp(hexadecimalCharacters, 1, hex.Length)];
    }
}

internal static partial class IntelTextAlgorithms
{
    private static readonly HashSet<string> StopWords = new(StringComparer.Ordinal)
    {
        "a", "about", "after", "all", "also", "an", "and", "any", "are", "as", "at",
        "be", "been", "before", "but", "by", "can", "could", "did", "do", "does", "for",
        "from", "had", "has", "have", "he", "her", "here", "him", "his", "how", "i",
        "if", "in", "into", "is", "it", "its", "may", "might", "more", "most", "not",
        "of", "on", "or", "our", "out", "over", "said", "she", "should", "so", "some",
        "such", "than", "that", "the", "their", "them", "then", "there", "these", "they",
        "this", "those", "to", "under", "up", "was", "we", "were", "what", "when",
        "where", "which", "who", "will", "with", "would", "you", "your"
    };

    [GeneratedRegex(@"[\p{L}\p{N}]+(?:[._:/-][\p{L}\p{N}]+)*", RegexOptions.CultureInvariant)]
    private static partial Regex WordRegex();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex WhitespaceRegex();

    [GeneratedRegex(@"(?<=[.!?])\s+|[\r\n]+", RegexOptions.CultureInvariant)]
    private static partial Regex SentenceSeparatorRegex();

    public static string NormalizeWhitespace(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? string.Empty
            : WhitespaceRegex().Replace(value, " ").Trim();

    public static string NormalizeDomain(string? value)
    {
        var normalized = NormalizeWhitespace(value);
        return normalized.Length == 0
            ? "unknown"
            : normalized.Normalize(NormalizationForm.FormKC).ToLowerInvariant();
    }

    public static IReadOnlyList<string> Tokenize(string? text, bool includeStopWords = false)
    {
        if (string.IsNullOrEmpty(text))
        {
            return Array.Empty<string>();
        }

        var tokens = new List<string>();
        foreach (Match match in WordRegex().Matches(text))
        {
            var token = match.Value.Normalize(NormalizationForm.FormKC).ToLowerInvariant();
            if (token.Length == 0 || (!includeStopWords && StopWords.Contains(token)))
            {
                continue;
            }

            tokens.Add(token);
        }

        return tokens;
    }

    public static SortedDictionary<string, int> TokenCounts(string? text)
    {
        var counts = new SortedDictionary<string, int>(StringComparer.Ordinal);
        foreach (var token in Tokenize(text))
        {
            counts[token] = counts.GetValueOrDefault(token) + 1;
        }

        return counts;
    }

    public static string NormalizeForExactKey(string? text) =>
        string.Join(' ', Tokenize(text, includeStopWords: true));

    public static string CombineSummaryAndContent(string? summary, string? content)
    {
        var cleanSummary = (summary ?? string.Empty).Trim();
        var cleanContent = (content ?? string.Empty).Trim();
        if (cleanSummary.Length == 0)
        {
            return cleanContent;
        }

        if (cleanContent.Length == 0)
        {
            return cleanSummary;
        }

        var comparableSummary = NormalizeWhitespace(cleanSummary);
        var comparableContent = NormalizeWhitespace(cleanContent);
        if (comparableContent.Contains(comparableSummary, StringComparison.OrdinalIgnoreCase))
        {
            return cleanContent;
        }

        return $"{cleanSummary}\n{cleanContent}";
    }

    public static IReadOnlyList<string> SplitSentences(string? text)
    {
        var normalized = NormalizeWhitespace(text);
        if (normalized.Length == 0)
        {
            return Array.Empty<string>();
        }

        return SentenceSeparatorRegex()
            .Split(normalized)
            .Select(sentence => sentence.Trim())
            .Where(sentence => sentence.Length > 0)
            .ToArray();
    }

    public static string[] StableDistinct(
        IEnumerable<string?>? values,
        bool ignoreCase = false)
    {
        var comparer = ignoreCase ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        return (values ?? Array.Empty<string?>())
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value!.Trim())
            .OrderBy(value => value, StringComparer.OrdinalIgnoreCase)
            .ThenBy(value => value, StringComparer.Ordinal)
            .Distinct(comparer)
            .ToArray();
    }

    public static string? CanonicalizeUrl(string? value)
    {
        var candidate = value?.Trim();
        if (string.IsNullOrEmpty(candidate)
            || !Uri.TryCreate(candidate, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return null;
        }

        var builder = new UriBuilder(uri)
        {
            Fragment = string.Empty,
            Host = uri.IdnHost.ToLowerInvariant()
        };

        var query = builder.Query.TrimStart('?');
        if (query.Length > 0)
        {
            var normalizedParts = query
                .Split('&', StringSplitOptions.RemoveEmptyEntries)
                .Where(part => !IsTrackingQueryPart(part))
                .OrderBy(part => QueryPartKey(part), StringComparer.OrdinalIgnoreCase)
                .ThenBy(part => QueryPartValue(part), StringComparer.Ordinal)
                .ThenBy(part => part, StringComparer.Ordinal)
                .ToArray();
            builder.Query = string.Join('&', normalizedParts);
        }
        else
        {
            builder.Query = string.Empty;
        }

        if (builder.Path.Length > 1)
        {
            builder.Path = builder.Path.TrimEnd('/');
        }

        return builder.Uri.AbsoluteUri.TrimEnd('/');
    }

    private static bool IsTrackingQueryPart(string part)
    {
        var key = QueryPartKey(part);
        return key.StartsWith("utm_", StringComparison.OrdinalIgnoreCase)
            || key.Equals("fbclid", StringComparison.OrdinalIgnoreCase)
            || key.Equals("gclid", StringComparison.OrdinalIgnoreCase)
            || key.Equals("mc_cid", StringComparison.OrdinalIgnoreCase)
            || key.Equals("mc_eid", StringComparison.OrdinalIgnoreCase);
    }

    private static string QueryPartKey(string part)
    {
        var separator = part.IndexOf('=');
        var rawKey = separator < 0 ? part : part[..separator];
        return Uri.UnescapeDataString(rawKey.Replace('+', ' '));
    }

    private static string QueryPartValue(string part)
    {
        var separator = part.IndexOf('=');
        return separator < 0
            ? string.Empty
            : Uri.UnescapeDataString(part[(separator + 1)..].Replace('+', ' '));
    }
}
