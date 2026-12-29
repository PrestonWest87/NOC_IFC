namespace NocIfc.Application.Intelligence.Preprocessing;

/// <summary>
/// Deterministic in-process preprocessing for intelligence batches. It performs no I/O and does
/// not mutate source records or the supplied collection.
/// </summary>
public sealed class IntelPreprocessor : IIntelPreprocessor
{
    public PreprocessedIntelBatch Preprocess(
        IReadOnlyCollection<RawIntelItem> items,
        IntelPreprocessorOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(items);

        var resolvedOptions = options ?? new IntelPreprocessorOptions();
        ValidateOptions(resolvedOptions);
        var tokenEstimator = new IntelTokenEstimator(resolvedOptions.TokenCounter);
        var inputItems = items
            .Select(item => item ?? throw new ArgumentException(
                "The intelligence collection cannot contain null items.",
                nameof(items)))
            .Select(Normalize)
            .ToArray();

        var deduplicatedGroups = IntelDeduplicator.Deduplicate(
            inputItems,
            tokenEstimator,
            resolvedOptions.SimHashMaxHammingDistance,
            resolvedOptions.FuzzyDuplicateSimilarityThreshold);
        var workingItems = deduplicatedGroups
            .Select(CreateWorkingItem)
            .ToArray();

        var clusters = IntelTopicClusterer.Cluster(
            workingItems,
            resolvedOptions.TopicSimilarityThreshold,
            resolvedOptions.MaxTopicClusterSize);

        var perItemBudget = Math.Min(
            resolvedOptions.MaxItemTokens,
            resolvedOptions.MaxOutputTokens);
        foreach (var item in workingItems.OrderBy(value => value.Id, StringComparer.Ordinal))
        {
            IntelSentenceCompressor.Compress(
                item,
                resolvedOptions.Query,
                perItemBudget,
                tokenEstimator);
            item.SelectionFloors = IntelMmrSelector.ClassifyFloors(item);
        }

        var selected = IntelMmrSelector.Select(
            workingItems,
            resolvedOptions,
            tokenEstimator);
        var outputItems = selected
            .Select(ToOutput)
            .ToArray();
        var estimatedTokenCount = outputItems.Sum(item => item.EstimatedTokens);

        return new PreprocessedIntelBatch
        {
            Query = resolvedOptions.Query,
            Items = outputItems,
            TopicClusters = clusters,
            InputCount = inputItems.Length,
            DeduplicatedCount = workingItems.Length,
            SelectedCount = outputItems.Length,
            DroppedCount = workingItems.Length - outputItems.Length,
            EstimatedTokenCount = estimatedTokenCount
        };
    }

    private static RawIntelItem Normalize(RawIntelItem item)
    {
        var id = (item.Id ?? string.Empty).Trim();
        var sourceId = (item.SourceId ?? string.Empty).Trim();
        var sourceName = (item.SourceName ?? string.Empty).Trim();
        var domain = string.IsNullOrWhiteSpace(item.Domain) ? "unknown" : item.Domain.Trim();
        var title = item.Title ?? string.Empty;
        var summary = item.Summary ?? string.Empty;
        var content = item.Content ?? string.Empty;
        var tags = IntelTextAlgorithms.StableDistinct(item.Tags);
        var cveIds = IntelTextAlgorithms.StableDistinct(item.CveIds);
        var entityTags = IntelTextAlgorithms.StableDistinct(item.EntityTags);
        var corroboration = NormalizeCorroboration(item.Corroboration);
        var metadata = CopyDictionary(item.Metadata);

        if (id.Length == 0)
        {
            var identityText = string.Join(
                '\n',
                sourceId,
                domain,
                item.Url ?? string.Empty,
                title,
                summary,
                content);
            id = $"intel-{IntelStableHash.Short(identityText)}";
        }

        return new RawIntelItem
        {
            Id = id,
            SourceId = sourceId,
            SourceName = sourceName,
            Domain = domain,
            Title = title,
            Summary = summary,
            Content = content,
            Url = string.IsNullOrWhiteSpace(item.Url) ? null : item.Url.Trim(),
            PublishedAt = item.PublishedAt,
            Tags = tags,
            CveIds = cveIds,
            EntityTags = entityTags,
            Corroboration = corroboration,
            Metadata = metadata,
            Location = string.IsNullOrWhiteSpace(item.Location) ? null : item.Location.Trim(),
            Region = string.IsNullOrWhiteSpace(item.Region) ? null : item.Region.Trim(),
            IsOperationalTechnology = item.IsOperationalTechnology,
            IsHazard = item.IsHazard,
            IsKnownExploitedVulnerability = item.IsKnownExploitedVulnerability,
            IsCloudService = item.IsCloudService,
            RelevanceScore = item.RelevanceScore is double score && double.IsFinite(score)
                ? Math.Clamp(score, 0d, 1d)
                : null
        };
    }

    private static IntelWorkingItem CreateWorkingItem(IntelDeduplicationGroup group)
    {
        var members = group.Members
            .OrderBy(IntelDeduplicator.StableItemKey, StringComparer.Ordinal)
            .ToArray();
        var representative = members
            .OrderByDescending(item =>
                IntelTextAlgorithms.CombineSummaryAndContent(item.Summary, item.Content).Length)
            .ThenByDescending(item => item.Title.Length)
            .ThenBy(IntelDeduplicator.StableItemKey, StringComparer.Ordinal)
            .First();
        var contributingItemIds = IntelTextAlgorithms.StableDistinct(members.Select(item => item.Id));
        var sourceIds = IntelTextAlgorithms.StableDistinct(
            members.Select(item => item.SourceId)
                .Concat(members.SelectMany(item => item.Corroboration.SourceIds)));
        var corroboratingItemIds = IntelTextAlgorithms.StableDistinct(
            contributingItemIds.Concat(members.SelectMany(item => item.Corroboration.ItemIds)));
        var domains = IntelTextAlgorithms.StableDistinct(
            members.Select(item => item.Domain),
            ignoreCase: true);
        var sourceUrls = IntelTextAlgorithms.StableDistinct(
            members.Select(item => item.Url),
            ignoreCase: true);
        var extracted = members.Select(IntelEntityExtractor.Extract).ToArray();
        var cveIds = IntelTextAlgorithms.StableDistinct(
            members.SelectMany(item => item.CveIds)
                .Concat(extracted.SelectMany(entities => entities.CveIds)),
            ignoreCase: true);
        var entityTags = IntelTextAlgorithms.StableDistinct(
            members.SelectMany(item => item.EntityTags)
                .Concat(extracted.SelectMany(entities => entities.EntityTags)),
            ignoreCase: true);
        var tags = IntelTextAlgorithms.StableDistinct(members.SelectMany(item => item.Tags));
        var corroborationContributions = members
            .Select(item => NormalizeCorroboration(item.Corroboration))
            .ToArray();
        var metadataContributions = members
            .Select(item => CopyDictionary(item.Metadata))
            .ToArray();
        var maximumReportedCount = members
            .Select(item => item.Corroboration.Count)
            .DefaultIfEmpty(0)
            .Max();
        var corroboration = new IntelCorroborationMetadata
        {
            Count = Math.Max(
                maximumReportedCount,
                Math.Max(sourceIds.Length, corroboratingItemIds.Length)),
            SourceIds = sourceIds,
            ItemIds = corroboratingItemIds,
            Attributes = new Dictionary<string, string>(StringComparer.Ordinal)
        };
        var relevanceValues = members
            .Where(item => item.RelevanceScore.HasValue)
            .Select(item => item.RelevanceScore!.Value)
            .ToArray();
        var latestPublishedAt = members
            .Where(item => item.PublishedAt.HasValue)
            .Select(item => item.PublishedAt!.Value)
            .OrderByDescending(value => value)
            .Select(value => (DateTimeOffset?)value)
            .FirstOrDefault();

        return new IntelWorkingItem
        {
            Id = representative.Id,
            Representative = representative,
            Members = members,
            Domains = domains,
            SourceIds = sourceIds,
            ContributingItemIds = contributingItemIds,
            CorroboratingItemIds = corroboratingItemIds,
            SourceUrls = sourceUrls,
            Tags = tags,
            CveIds = cveIds,
            EntityTags = entityTags,
            Corroboration = corroboration,
            CorroborationContributions = corroborationContributions,
            MetadataContributions = metadataContributions,
            PublishedAt = latestPublishedAt,
            OriginalContent = IntelTextAlgorithms.CombineSummaryAndContent(
                representative.Summary,
                representative.Content),
            SimHash = group.SimHash,
            RelevanceScore = relevanceValues.Length == 0 ? null : relevanceValues.Max(),
            IsOperationalTechnology = members.Any(item => item.IsOperationalTechnology),
            IsHazard = members.Any(item => item.IsHazard),
            IsKnownExploitedVulnerability = members.Any(item => item.IsKnownExploitedVulnerability),
            IsCloudService = members.Any(item => item.IsCloudService)
        };
    }

    private static PreprocessedIntelItem ToOutput(IntelWorkingItem item) =>
        new()
        {
            Id = item.Id,
            SourceId = item.SourceId,
            SourceName = item.SourceName,
            Domain = item.Domain,
            Domains = item.Domains,
            SourceIds = item.SourceIds,
            ContributingItemIds = item.ContributingItemIds,
            SourceUrls = item.SourceUrls,
            Url = item.Representative.Url,
            PublishedAt = item.PublishedAt,
            Title = item.Title,
            Summary = item.Summary,
            OriginalContent = item.OriginalContent,
            CompressedTitle = item.CompressedTitle,
            Content = item.CompressedContent,
            PromptText = item.PromptText,
            Tags = item.Tags,
            CveIds = item.CveIds,
            EntityTags = item.EntityTags,
            TopicClusterIds = IntelTextAlgorithms.StableDistinct(item.TopicClusterIds),
            SelectionFloors = item.SelectionFloors,
            Corroboration = item.Corroboration,
            CorroborationContributions = item.CorroborationContributions,
            MetadataContributions = item.MetadataContributions,
            SimHash = item.SimHash,
            DuplicateCount = Math.Max(0, item.Members.Count - 1),
            EstimatedTokens = item.EstimatedTokens,
            QueryRelevance = item.QueryRelevance,
            SelectionRank = item.SelectionRank,
            SelectionScore = item.SelectionScore
        };

    private static IntelCorroborationMetadata NormalizeCorroboration(
        IntelCorroborationMetadata? corroboration)
    {
        if (corroboration is null)
        {
            return new IntelCorroborationMetadata();
        }

        return new IntelCorroborationMetadata
        {
            Count = Math.Max(0, corroboration.Count),
            SourceIds = IntelTextAlgorithms.StableDistinct(corroboration.SourceIds),
            ItemIds = IntelTextAlgorithms.StableDistinct(corroboration.ItemIds),
            Attributes = CopyDictionary(corroboration.Attributes)
        };
    }

    private static IReadOnlyDictionary<string, string> CopyDictionary(
        IReadOnlyDictionary<string, string>? dictionary)
    {
        var copy = new SortedDictionary<string, string>(StringComparer.Ordinal);
        if (dictionary is null)
        {
            return copy;
        }

        foreach (var pair in dictionary.OrderBy(entry => entry.Key, StringComparer.Ordinal))
        {
            if (pair.Key is not null)
            {
                copy[pair.Key] = pair.Value ?? string.Empty;
            }
        }

        return copy;
    }

    private static void ValidateOptions(IntelPreprocessorOptions options)
    {
        if (options.MaxOutputTokens < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options.MaxOutputTokens),
                "The output token budget cannot be negative.");
        }

        if (options.MaxItemTokens < 1)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options.MaxItemTokens),
                "The per-item token budget must be positive.");
        }

        if (options.MaxSelectedItems < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options.MaxSelectedItems),
                "The selected-item limit cannot be negative.");
        }

        if (options.SimHashMaxHammingDistance is < 0 or > 3)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options.SimHashMaxHammingDistance),
                "Four 16-bit bands support a guaranteed candidate lookup only for distances from zero through three.");
        }

        if (options.FuzzyDuplicateSimilarityThreshold is < 0 or > 100)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options.FuzzyDuplicateSimilarityThreshold),
                "The fuzzy duplicate similarity threshold must be between zero and one hundred.");
        }

        if (!double.IsFinite(options.TopicSimilarityThreshold)
            || options.TopicSimilarityThreshold is < 0d or > 1d)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options.TopicSimilarityThreshold),
                "The topic similarity threshold must be between zero and one.");
        }

        if (options.MaxTopicClusterSize is < 1 or > 12)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options.MaxTopicClusterSize),
                "Topic clusters must have a maximum size between one and twelve.");
        }

        if (!double.IsFinite(options.MmrLambda) || options.MmrLambda is < 0d or > 1d)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options.MmrLambda),
                "The MMR lambda must be between zero and one.");
        }

        if (options.MinimumOtIcsItems < 0
            || options.MinimumArkansasHazardItems < 0
            || options.MinimumKevItems < 0
            || options.MinimumCloudItems < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "Selection floor counts cannot be negative.");
        }
    }
}
