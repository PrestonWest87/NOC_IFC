namespace NocIfc.Application.Intelligence.Preprocessing;

/// <summary>
/// Runs deterministic, local-only preprocessing over a set of raw intelligence items.
/// </summary>
public interface IIntelPreprocessor
{
    PreprocessedIntelBatch Preprocess(
        IReadOnlyCollection<RawIntelItem> items,
        IntelPreprocessorOptions? options = null);
}

/// <summary>
/// Source-shaped intelligence data. Collections are copied by the preprocessor before use.
/// </summary>
public sealed record RawIntelItem
{
    public string Id { get; init; } = string.Empty;
    public string SourceId { get; init; } = string.Empty;
    public string SourceName { get; init; } = string.Empty;
    public string Domain { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Summary { get; init; } = string.Empty;
    public string Content { get; init; } = string.Empty;
    public string? Url { get; init; }
    public DateTimeOffset? PublishedAt { get; init; }

    public IReadOnlyCollection<string> Tags { get; init; } = Array.Empty<string>();
    public IReadOnlyCollection<string> CveIds { get; init; } = Array.Empty<string>();
    public IReadOnlyCollection<string> EntityTags { get; init; } = Array.Empty<string>();
    public IntelCorroborationMetadata Corroboration { get; init; } = new();
    public IReadOnlyDictionary<string, string> Metadata { get; init; } =
        new Dictionary<string, string>(StringComparer.Ordinal);

    public string? Location { get; init; }
    public string? Region { get; init; }
    public bool IsOperationalTechnology { get; init; }
    public bool IsHazard { get; init; }
    public bool IsKnownExploitedVulnerability { get; init; }
    public bool IsCloudService { get; init; }
    public double? RelevanceScore { get; init; }
}

/// <summary>
/// Corroboration supplied by an ingestion or correlation source.
/// Contributions are retained separately in preprocessed output when items are merged.
/// </summary>
public sealed record IntelCorroborationMetadata
{
    public int Count { get; init; }
    public IReadOnlyCollection<string> SourceIds { get; init; } = Array.Empty<string>();
    public IReadOnlyCollection<string> ItemIds { get; init; } = Array.Empty<string>();
    public IReadOnlyDictionary<string, string> Attributes { get; init; } =
        new Dictionary<string, string>(StringComparer.Ordinal);
}

/// <summary>
/// Bounds and deterministic scoring controls for <see cref="IntelPreprocessor"/>.
/// </summary>
public sealed record IntelPreprocessorOptions
{
    public string Query { get; init; } = string.Empty;
    public int MaxOutputTokens { get; init; } = 6_000;
    public int MaxItemTokens { get; init; } = 320;
    public int MaxSelectedItems { get; init; } = 100;

    /// <summary>
    /// Optional stable token counter. It must return the same non-negative result for the same
    /// input. If omitted, preprocessing uses ceil(UTF-8 byte count / 4), a deterministic sizing
    /// fallback rather than a model-tokenizer guarantee.
    /// </summary>
    public Func<string, int>? TokenCounter { get; init; }

    /// <summary>
    /// Four 16-bit SimHash bands guarantee candidate generation for distances up to three.
    /// </summary>
    public int SimHashMaxHammingDistance { get; init; } = 3;
    public int FuzzyDuplicateSimilarityThreshold { get; init; } = 96;

    public double TopicSimilarityThreshold { get; init; } = 0.32;
    public int MaxTopicClusterSize { get; init; } = 12;
    public double MmrLambda { get; init; } = 0.72;

    public int MinimumOtIcsItems { get; init; } = 1;
    public int MinimumArkansasHazardItems { get; init; } = 1;
    public int MinimumKevItems { get; init; } = 1;
    public int MinimumCloudItems { get; init; } = 1;
}

public enum IntelSelectionFloor
{
    OtIcs = 0,
    ArkansasHazard = 1,
    Kev = 2,
    Cloud = 3
}

/// <summary>
/// One selected, compressed item. <see cref="Content"/> is the compressed content; the original
/// representative content and every merged source identifier remain available separately.
/// </summary>
public sealed record PreprocessedIntelItem
{
    public string Id { get; init; } = string.Empty;
    public string SourceId { get; init; } = string.Empty;
    public string SourceName { get; init; } = string.Empty;
    public string Domain { get; init; } = string.Empty;
    public IReadOnlyList<string> Domains { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> SourceIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> ContributingItemIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> SourceUrls { get; init; } = Array.Empty<string>();
    public string? Url { get; init; }
    public DateTimeOffset? PublishedAt { get; init; }

    public string Title { get; init; } = string.Empty;
    public string Summary { get; init; } = string.Empty;
    public string OriginalContent { get; init; } = string.Empty;
    public string CompressedTitle { get; init; } = string.Empty;
    public string Content { get; init; } = string.Empty;
    public string CompressedContent => Content;
    public string PromptText { get; init; } = string.Empty;

    public IReadOnlyList<string> Tags { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> CveIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> EntityTags { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> TopicClusterIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<IntelSelectionFloor> SelectionFloors { get; init; } =
        Array.Empty<IntelSelectionFloor>();

    public IntelCorroborationMetadata Corroboration { get; init; } = new();
    public IReadOnlyList<IntelCorroborationMetadata> CorroborationContributions { get; init; } =
        Array.Empty<IntelCorroborationMetadata>();
    public IReadOnlyList<IReadOnlyDictionary<string, string>> MetadataContributions { get; init; } =
        Array.Empty<IReadOnlyDictionary<string, string>>();

    public ulong SimHash { get; init; }
    public int DuplicateCount { get; init; }
    public int EstimatedTokens { get; init; }
    public double QueryRelevance { get; init; }
    public int SelectionRank { get; init; }
    public double SelectionScore { get; init; }
}

public sealed record PreprocessedIntelTopicCluster
{
    public string Id { get; init; } = string.Empty;
    public string Domain { get; init; } = string.Empty;
    public IReadOnlyList<string> ItemIds { get; init; } = Array.Empty<string>();
}

public sealed record PreprocessedIntelBatch
{
    public string Query { get; init; } = string.Empty;
    public IReadOnlyList<PreprocessedIntelItem> Items { get; init; } =
        Array.Empty<PreprocessedIntelItem>();
    public IReadOnlyList<PreprocessedIntelTopicCluster> TopicClusters { get; init; } =
        Array.Empty<PreprocessedIntelTopicCluster>();
    public int InputCount { get; init; }
    public int DeduplicatedCount { get; init; }
    public int SelectedCount { get; init; }
    public int DroppedCount { get; init; }
    public int EstimatedTokenCount { get; init; }
}
