using System.Numerics;
using System.Text;
using System.Text.RegularExpressions;
using FuzzierSharp;

namespace NocIfc.Application.Intelligence.Preprocessing;

internal sealed record IntelDeduplicationGroup(
    IReadOnlyList<RawIntelItem> Members,
    ulong SimHash);

internal static class IntelDeduplicator
{
    private const int BandCount = 4;
    private const int BitsPerBand = 16;
    private static readonly Regex CveRegex = new(
        @"\bCVE-\d{4}-\d{4,}\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex StableNumericIdentifierRegex = new(
        @"\b(?:CVE-\d{4}-\d+|(?:APT|UNC|TA)\s*[- ]?\s*\d{1,4}|\d+)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly string[] StableEntityTagPrefixes =
    [
        "CVE:",
        "HAZARD-ID:",
        "CRIME-ID:",
        "CLOUD-INCIDENT:"
    ];
    private const ulong BandMask = 0xFFFF;

    public static IReadOnlyList<IntelDeduplicationGroup> Deduplicate(
        IReadOnlyList<RawIntelItem> items,
        IntelTokenEstimator tokenEstimator,
        int maximumHammingDistance,
        int minimumFuzzySimilarity)
    {
        if (items.Count == 0)
        {
            return Array.Empty<IntelDeduplicationGroup>();
        }

        // Deduplication is global; merged output retains all source domains for the later
        // per-domain clustering and selection-floor checks.
        // The exact-key pass is deliberately first so exact matches can be unioned before
        // SimHash candidate checks; those checks skip items already in the same component.
        var ordered = items
            .Select((item, index) => new OrderedItem(
                index,
                tokenEstimator.Count(BuildCostText(item)),
                StableItemKey(item)))
            .OrderBy(item => item.EstimatedTokens)
            .ThenBy(item => item.StableKey, StringComparer.Ordinal)
            .ToArray();

        var unionFind = new UnionFind(items.Count);
        var exactKeys = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var orderedItem in ordered)
        {
            var key = BuildExactKey(items[orderedItem.Index]);
            if (exactKeys.TryGetValue(key, out var previousIndex))
            {
                unionFind.Union(orderedItem.Index, previousIndex);
            }
            else
            {
                exactKeys[key] = orderedItem.Index;
            }
        }

        var hashes = new ulong[items.Count];
        var hasText = new bool[items.Count];
        var buckets = new Dictionary<BandKey, List<int>>();
        var cveBuckets = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
        var cves = items.Select(ExtractCveIds).ToArray();
        var fuzzyTexts = items.Select(BuildFuzzyText).ToArray();
        var numericIdentifiers = fuzzyTexts
            .Select(ExtractStableNumericIdentifiers)
            .ToArray();
        var stableEntityTags = items
            .Select(StableEntityTags)
            .ToArray();
        var orderRank = new int[items.Count];

        for (var rank = 0; rank < ordered.Length; rank++)
        {
            var itemIndex = ordered[rank].Index;
            orderRank[itemIndex] = rank;
            hashes[itemIndex] = ComputeSimHash(items[itemIndex], out hasText[itemIndex]);
        }

        foreach (var orderedItem in ordered)
        {
            var itemIndex = orderedItem.Index;
            if (!hasText[itemIndex])
            {
                continue;
            }

            var candidates = new HashSet<int>();
            for (var band = 0; band < BandCount; band++)
            {
                var key = GetBandKey(hashes[itemIndex], band);
                if (buckets.TryGetValue(key, out var bucket))
                {
                    foreach (var candidateIndex in bucket)
                    {
                        candidates.Add(candidateIndex);
                    }
                }
            }
            foreach (var cve in cves[itemIndex])
            {
                if (cveBuckets.TryGetValue(cve, out var bucket))
                {
                    foreach (var candidateIndex in bucket)
                    {
                        candidates.Add(candidateIndex);
                    }
                }
            }

            foreach (var candidateIndex in candidates.OrderBy(index => orderRank[index]))
            {
                if (unionFind.Find(itemIndex) == unionFind.Find(candidateIndex))
                {
                    continue;
                }

                if (HasConflictingStableIdentifiers(
                        numericIdentifiers[itemIndex],
                        numericIdentifiers[candidateIndex],
                        stableEntityTags[itemIndex],
                        stableEntityTags[candidateIndex]))
                {
                    continue;
                }

                var distance = BitOperations.PopCount(hashes[itemIndex] ^ hashes[candidateIndex]);
                var sharesCve = cves[itemIndex].Overlaps(cves[candidateIndex]);
                if ((distance <= maximumHammingDistance || sharesCve)
                    && FuzzyDuplicateSimilarity(
                        fuzzyTexts[itemIndex],
                        fuzzyTexts[candidateIndex]) >= minimumFuzzySimilarity)
                {
                    unionFind.Union(itemIndex, candidateIndex);
                }
            }

            for (var band = 0; band < BandCount; band++)
            {
                var key = GetBandKey(hashes[itemIndex], band);
                if (!buckets.TryGetValue(key, out var bucket))
                {
                    bucket = [];
                    buckets[key] = bucket;
                }

                bucket.Add(itemIndex);
            }
            foreach (var cve in cves[itemIndex])
            {
                if (!cveBuckets.TryGetValue(cve, out var bucket))
                {
                    bucket = [];
                    cveBuckets[cve] = bucket;
                }

                bucket.Add(itemIndex);
            }
        }

        return Enumerable.Range(0, items.Count)
            .GroupBy(unionFind.Find)
            .Select(group =>
            {
                var members = group
                    .Select(index => items[index])
                    .OrderBy(StableItemKey, StringComparer.Ordinal)
                    .ToArray();
                var representativeIndex = group
                    .OrderByDescending(index => IntelTextAlgorithms.CombineSummaryAndContent(
                        items[index].Summary,
                        items[index].Content).Length)
                    .ThenByDescending(index => items[index].Title.Length)
                    .ThenBy(index => StableItemKey(items[index]), StringComparer.Ordinal)
                    .First();

                return new IntelDeduplicationGroup(members, hashes[representativeIndex]);
            })
            .OrderBy(group => StableItemKey(group.Members[0]), StringComparer.Ordinal)
            .ToArray();
    }

    internal static string StableItemKey(RawIntelItem item)
    {
        var builder = new StringBuilder();
        Append(item.Id);
        Append(item.SourceId);
        Append(item.SourceName);
        Append(item.Domain);
        Append(item.Url ?? string.Empty);
        Append(item.Title);
        Append(item.Summary);
        Append(item.Content);
        Append(item.Location ?? string.Empty);
        Append(item.Region ?? string.Empty);
        Append(item.PublishedAt?.ToUniversalTime().ToString("O") ?? string.Empty);
        Append(item.IsOperationalTechnology ? "1" : "0");
        Append(item.IsHazard ? "1" : "0");
        Append(item.IsKnownExploitedVulnerability ? "1" : "0");
        Append(item.IsCloudService ? "1" : "0");
        Append(item.RelevanceScore?.ToString("R", System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty);

        foreach (var value in IntelTextAlgorithms.StableDistinct(item.Tags))
        {
            Append(value);
        }

        foreach (var value in IntelTextAlgorithms.StableDistinct(item.CveIds))
        {
            Append(value);
        }

        foreach (var value in IntelTextAlgorithms.StableDistinct(item.EntityTags))
        {
            Append(value);
        }

        foreach (var value in IntelTextAlgorithms.StableDistinct(item.Corroboration.SourceIds))
        {
            Append(value);
        }

        foreach (var value in IntelTextAlgorithms.StableDistinct(item.Corroboration.ItemIds))
        {
            Append(value);
        }

        foreach (var pair in item.Corroboration.Attributes.OrderBy(
                     entry => entry.Key,
                     StringComparer.Ordinal))
        {
            Append(pair.Key);
            Append(pair.Value);
        }

        foreach (var pair in item.Metadata.OrderBy(entry => entry.Key, StringComparer.Ordinal))
        {
            Append(pair.Key);
            Append(pair.Value);
        }

        Append(item.Corroboration.Count.ToString(System.Globalization.CultureInfo.InvariantCulture));
        return builder.ToString();

        void Append(string value)
        {
            builder.Append(value.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
            builder.Append(':');
            builder.Append(value);
            builder.Append('|');
        }
    }

    private static string BuildCostText(RawIntelItem item) =>
        string.Join(
            '\n',
            item.Title,
            item.Summary,
            item.Content,
            string.Join(' ', item.Tags),
            string.Join(' ', item.CveIds),
            string.Join(' ', item.EntityTags));

    private static int FuzzyDuplicateSimilarity(string left, string right)
    {
        if (left.Length < 80 || right.Length < 80)
        {
            return 0;
        }

        var lengthRatio = Math.Min(left.Length, right.Length) / (double)Math.Max(left.Length, right.Length);
        if (lengthRatio < 0.8d)
        {
            return 0;
        }

        return Fuzz.Ratio(SampleForFuzzyComparison(left), SampleForFuzzyComparison(right));
    }

    private static bool HasConflictingStableIdentifiers(
        IReadOnlySet<string> firstNumbers,
        IReadOnlySet<string> secondNumbers,
        IReadOnlySet<string> firstEntities,
        IReadOnlySet<string> secondEntities)
    {
        return (firstNumbers.Count > 0 || secondNumbers.Count > 0)
                && !firstNumbers.SetEquals(secondNumbers)
            || (firstEntities.Count > 0 || secondEntities.Count > 0)
                && !firstEntities.SetEquals(secondEntities);
    }

    private static HashSet<string> ExtractStableNumericIdentifiers(string fuzzyText) =>
        StableNumericIdentifierRegex.Matches(fuzzyText)
            .Select(match => match.Value.ToUpperInvariant())
            .ToHashSet(StringComparer.Ordinal);

    private static HashSet<string> StableEntityTags(RawIntelItem item) =>
        item.EntityTags
            .Where(tag => StableEntityTagPrefixes.Any(prefix =>
                tag.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
            .Select(tag => tag.Trim().ToUpperInvariant())
            .ToHashSet(StringComparer.Ordinal);

    private static string BuildFuzzyText(RawIntelItem item) =>
        IntelTextAlgorithms.NormalizeWhitespace(
            string.Join(' ', item.Title, item.Summary, item.Content))
            .ToLowerInvariant();

    private static HashSet<string> ExtractCveIds(RawIntelItem item)
    {
        var text = string.Join(
            ' ',
            item.Title,
            item.Summary,
            item.Content,
            string.Join(' ', item.CveIds));
        return CveRegex.Matches(text)
            .Select(match => match.Value.ToUpperInvariant())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private static string SampleForFuzzyComparison(string value)
    {
        const int maximumCharacters = 2_000;
        const int prefixCharacters = 1_200;
        if (value.Length <= maximumCharacters)
        {
            return value;
        }

        var suffixCharacters = maximumCharacters - prefixCharacters;
        return $"{value[..prefixCharacters]} {value[^suffixCharacters..]}";
    }

    private static string BuildExactKey(RawIntelItem item)
    {
        var canonicalUrl = IntelTextAlgorithms.CanonicalizeUrl(item.Url);
        if (canonicalUrl is not null)
        {
            return $"url:{canonicalUrl}";
        }

        var normalizedText = IntelTextAlgorithms.NormalizeForExactKey(
            string.Join(
                '\n',
                item.Title,
                IntelTextAlgorithms.CombineSummaryAndContent(item.Summary, item.Content)));
        return normalizedText.Length > 0
            ? $"text:{normalizedText}"
            : $"id:{item.Id}";
    }

    private static ulong ComputeSimHash(RawIntelItem item, out bool hasText)
    {
        var accumulators = new long[64];
        var foundText = false;
        AddFeatures(item.Title, weight: 2);
        AddFeatures(IntelTextAlgorithms.CombineSummaryAndContent(item.Summary, item.Content), weight: 1);

        hasText = foundText;
        if (!foundText)
        {
            return 0;
        }

        ulong signature = 0;
        for (var bit = 0; bit < accumulators.Length; bit++)
        {
            if (accumulators[bit] > 0)
            {
                signature |= 1UL << bit;
            }
        }

        return signature;

        void AddFeatures(string? text, int weight)
        {
            foreach (var token in IntelTextAlgorithms.Tokenize(text, includeStopWords: true))
            {
                foundText = true;
                var hash = StableFnv1A64(token);
                for (var bit = 0; bit < 64; bit++)
                {
                    accumulators[bit] += ((hash >> bit) & 1UL) == 1UL ? weight : -weight;
                }
            }
        }
    }

    private static ulong StableFnv1A64(string value)
    {
        const ulong offsetBasis = 14_695_981_039_346_656_037UL;
        const ulong prime = 1_099_511_628_211UL;
        var hash = offsetBasis;
        foreach (var valueByte in Encoding.UTF8.GetBytes(value))
        {
            hash ^= valueByte;
            hash *= prime;
        }

        return hash;
    }

    private static BandKey GetBandKey(ulong hash, int band)
    {
        var shift = band * BitsPerBand;
        return new BandKey(band, (ushort)((hash >> shift) & BandMask));
    }

    private readonly record struct OrderedItem(int Index, int EstimatedTokens, string StableKey);
    private readonly record struct BandKey(int Band, ushort Value);

    private sealed class UnionFind(int count)
    {
        private readonly int[] _parents = Enumerable.Range(0, count).ToArray();
        private readonly byte[] _ranks = new byte[count];

        public int Find(int value)
        {
            var root = value;
            while (_parents[root] != root)
            {
                root = _parents[root];
            }

            while (_parents[value] != value)
            {
                var parent = _parents[value];
                _parents[value] = root;
                value = parent;
            }

            return root;
        }

        public void Union(int first, int second)
        {
            var firstRoot = Find(first);
            var secondRoot = Find(second);
            if (firstRoot == secondRoot)
            {
                return;
            }

            if (_ranks[firstRoot] < _ranks[secondRoot])
            {
                _parents[firstRoot] = secondRoot;
                return;
            }

            if (_ranks[firstRoot] > _ranks[secondRoot])
            {
                _parents[secondRoot] = firstRoot;
                return;
            }

            var parent = Math.Min(firstRoot, secondRoot);
            var child = Math.Max(firstRoot, secondRoot);
            _parents[child] = parent;
            _ranks[parent]++;
        }
    }
}
