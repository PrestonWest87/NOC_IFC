namespace NocIfc.Domain.Threat;

public static class ArticleScoreStatuses
{
    public const string Legacy = "legacy";
    public const string Scored = "scored";
    public const string Uncertain = "uncertain";
    public const string Unscored = "unscored";
}

public static class ArticleScoreBands
{
    public const string Low = "low";
    public const string Watch = "watch";
    public const string High = "high";
    public const string Critical = "critical";

    public static string? FromScore(double? score)
    {
        if (score is null)
        {
            return null;
        }

        if (!double.IsFinite(score.Value) || score is < 0 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(score), "Article scores must be between 0 and 100.");
        }

        return score.Value switch
        {
            >= 80 => Critical,
            >= 50 => High,
            >= 40 => Watch,
            _ => Low,
        };
    }
}

public static class ArticleScoreConfidenceLevels
{
    public const string High = "high";
    public const string Medium = "medium";
    public const string Low = "low";
    public const string Unknown = "unknown";
}

public static class ArticleScoreFactorNames
{
    public const string Relevance = "relevance";
    public const string Severity = "severity";
    public const string LocalImpact = "local_impact";
    public const string EvidenceStrength = "evidence_strength";
    public const string SourceQuality = "source_quality";
    public const string Freshness = "freshness";
    public const string ManualBoost = "manual_boost";
}

public static class ArticleScoreFactorEffects
{
    public const string Increases = "increases";
    public const string Decreases = "decreases";
    public const string Neutral = "neutral";
    public const string Unknown = "unknown";
}

public sealed record ArticleScoreFactor(
    string Name,
    double? Value,
    string Effect,
    string Reason,
    IReadOnlyList<string> Evidence);

public sealed record ArticleScoreDetails(
    string Confidence,
    string SourceQuality,
    int? MethodVersion,
    IReadOnlyList<string> PublisherHosts,
    IReadOnlyList<ArticleScoreFactor> Factors);

public sealed record ArticleScoreAssessment(
    double? AutomatedScore,
    int ManualScoreBoost,
    double? LegacyScore,
    string? PriorityBand,
    string Status,
    string Confidence,
    string SourceQuality,
    int? MethodVersion,
    DateTime? AssessedAt,
    IReadOnlyList<ArticleScoreFactor> Factors,
    IReadOnlyList<string>? PublisherHosts = null);
