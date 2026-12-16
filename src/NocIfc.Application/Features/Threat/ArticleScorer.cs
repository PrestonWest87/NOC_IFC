using System.Text.RegularExpressions;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

public sealed record ArticleScoringResult(ArticleScoreAssessment Assessment, IReadOnlyList<string> KeywordsFound);

public sealed record ArticleScoringInput(
    string? Title,
    string? Summary,
    string? Link,
    DateTime? PublishedAt,
    string? Category,
    string? SourceQuality,
    IReadOnlyList<KeywordWeight> KeywordWeights,
    DateTime NowUtc);

public static class ArticleScorer
{
    public const int MethodVersion = 2;
    private const int MaxTitleCharacters = 512;
    private const int MaxSummaryCharacters = 4096;
    private static readonly Regex CvePattern = new(@"\bCVE-\d{4}-\d{4,}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly string[] InfrastructureTerms =
        ["utility", "grid", "scada", "ics", "electric", "energy", "substation", "water treatment", "telecom", "fiber", "control center", "critical infrastructure", "industrial control"];
    private static readonly string[] LocalTerms =
        ["arkansas", "little rock", "pulaski", "benton", "cooperative", "monitored site", "control center", "treatment plant", "substation"];
    private static readonly string[] CriticalTerms =
        ["actively exploited", "exploited in the wild", "zero-day", "zero day", "ransomware", "outage", "sabotage", "fatal", "evacuation", "tornado warning"];
    private static readonly string[] HighTerms =
        ["vulnerability", "exploit", "intrusion", "breach", "disrupt", "attack", "phishing", "flood warning", "severe warning"];
    private static readonly string[] ModerateTerms =
        ["advisory", "scanning", "scan", "theft", "maintenance", "watch"];
    private static readonly string[] VerifiedTerms =
        ["cisa", "confirmed", "authorities", "official", "observed", "reported", "vendor advisory"];
    private static readonly string[] ContextOnlyTerms =
        ["opinion", "editorial", "metaphor", "fictional", "satire", "product launch", "funding proposal", "future proposal", "historical", "retrospective", "correction", "retract", "withdraw", "did not occur", "not exploited", "no evidence", "no compromise"];

    public static ArticleScoringResult Score(ArticleScoringInput input) => Score(
        input.Title,
        input.Summary,
        input.Link,
        input.PublishedAt,
        input.Category,
        input.SourceQuality,
        input.KeywordWeights,
        input.NowUtc);

    public static ArticleScoringResult Score(
        string? title,
        string? summary,
        string? link,
        DateTime? publishedAt,
        string? category,
        string? sourceQuality,
        IReadOnlyList<KeywordWeight> keywordWeights,
        DateTime nowUtc)
    {
        var boundedTitle = Bound(title, MaxTitleCharacters);
        var boundedSummary = Bound(FeedText.ToPlainText(summary), MaxSummaryCharacters);
        var text = $"{boundedTitle} {boundedSummary}".Trim();
        var normalized = text.ToLowerInvariant();
        var quality = NormalizeSourceQuality(sourceQuality);
        var publishers = PublisherHost(link);
        if (text.Length == 0)
        {
            return new ArticleScoringResult(
                new ArticleScoreAssessment(null, 0, null, null, ArticleScoreStatuses.Unscored,
                    ArticleScoreConfidenceLevels.Unknown, quality, null, null, [], publishers),
                []);
        }

        var keywordSignal = KeywordScorer.Score(text, keywordWeights);
        var categoryRelevant = IsRelevantCategory(category);
        var infrastructureContext = ContainsAny(normalized, InfrastructureTerms);
        var contextOnly = ContainsAny(normalized, ContextOnlyTerms)
            || (!categoryRelevant && !infrastructureContext);
        var relevance = categoryRelevant || infrastructureContext
            ? Math.Clamp((categoryRelevant ? 45 : 25) + Math.Min(keywordSignal.Score * 0.35, 25)
                + (infrastructureContext ? 25 : 0), 0, 100)
            : Math.Min(35, keywordSignal.Score * 0.35);
        if (contextOnly) relevance = Math.Min(relevance, 25);

        var severity = ContainsAny(normalized, CriticalTerms) ? 95
            : ContainsAny(normalized, HighTerms) ? 75
            : ContainsAny(normalized, ModerateTerms) ? 45
            : 20;
        var localImpact = ContainsAny(normalized, LocalTerms) ? 80
            : infrastructureContext ? 60
            : 20;
        var evidenceStrength = CvePattern.IsMatch(text) || ContainsAny(normalized, VerifiedTerms) ? 85
            : categoryRelevant ? 60
            : 30;
        if (contextOnly)
        {
            severity = Math.Min(severity, 20);
            evidenceStrength = Math.Min(evidenceStrength, 20);
        }
        var sourceValue = quality switch
        {
            "high" => 100,
            "medium" => 70,
            "low" => 25,
            _ => 50,
        };
        var freshness = Freshness(publishedAt, nowUtc);
        // shortcut: factor weights remain provisional until analysts review the synthetic corpus; calibrate against an adjudicated set before release.
        var score = (int)Math.Round(
            relevance * 0.35 + severity * 0.25 + localImpact * 0.15
            + evidenceStrength * 0.15 + sourceValue * 0.05 + freshness.Value * 0.05,
            MidpointRounding.AwayFromZero);
        if (contextOnly) score = Math.Min(score, 39);
        score = Math.Clamp(score, 0, 100);

        var confidence = evidenceStrength >= 80
            ? ArticleScoreConfidenceLevels.High
            : evidenceStrength >= 55 ? ArticleScoreConfidenceLevels.Medium : ArticleScoreConfidenceLevels.Low;
        var status = !contextOnly && relevance >= 45 && evidenceStrength >= 55
            ? ArticleScoreStatuses.Scored
            : ArticleScoreStatuses.Uncertain;
        var factors = new[]
        {
            Factor(ArticleScoreFactorNames.Relevance, relevance,
                contextOnly ? "Context signals are weak or the article is historical, corrective, or opinion content." : "Relevant domain and configured keyword signals are present.", boundedTitle, boundedSummary),
            Factor(ArticleScoreFactorNames.Severity, severity, "Severity is derived from reported event and impact language.", boundedTitle, boundedSummary),
            Factor(ArticleScoreFactorNames.LocalImpact, localImpact, "Local impact reflects named infrastructure, facilities, or regional context.", boundedTitle, boundedSummary),
            Factor(ArticleScoreFactorNames.EvidenceStrength, evidenceStrength, "Evidence strength reflects named CVEs, authoritative reporting, and corroborating facts.", boundedTitle, boundedSummary),
            Factor(ArticleScoreFactorNames.SourceQuality, sourceValue, quality == "unknown" ? "Source quality is unknown and contributes neutrally." : $"Feed reliability is rated {quality}.", boundedTitle),
            Factor(ArticleScoreFactorNames.Freshness, freshness.Value, freshness.Reason, boundedTitle),
        };
        var assessment = new ArticleScoreAssessment(
            score, 0, null, ArticleScoreBands.FromScore(score), status, confidence, quality,
            MethodVersion, nowUtc, factors, publishers);
        return new ArticleScoringResult(assessment, keywordSignal.Reasons);
    }

    private static ArticleScoreFactor Factor(string name, double value, string reason, params string[] evidence)
    {
        var boundedEvidence = evidence.Where(item => !string.IsNullOrWhiteSpace(item))
            .Select(item => Bound(item, 256)).Take(2).ToArray();
        var boundedReason = Bound(reason, 256);
        var effect = value >= 60 ? ArticleScoreFactorEffects.Increases
            : value <= 40 ? ArticleScoreFactorEffects.Decreases
            : ArticleScoreFactorEffects.Neutral;
        return new ArticleScoreFactor(name, value, effect, boundedReason, boundedEvidence);
    }

    private static (int Value, string Reason) Freshness(DateTime? publishedAt, DateTime nowUtc)
    {
        if (publishedAt is null) return (50, "Publication time is unknown; freshness is neutral.");
        var age = nowUtc - publishedAt.Value;
        if (age < TimeSpan.Zero) return (50, "Publication time is in the future; freshness is neutral.");
        if (age <= TimeSpan.FromHours(24)) return (100, "Published within the last 24 hours.");
        if (age <= TimeSpan.FromHours(72)) return (80, "Published within the last 72 hours.");
        if (age <= TimeSpan.FromDays(7)) return (60, "Published within the last seven days.");
        if (age <= TimeSpan.FromDays(30)) return (40, "Published within the last 30 days.");
        return (20, "Publication is more than 30 days old.");
    }

    private static bool IsRelevantCategory(string? category) =>
        category is not null && category is not ("General" or "Geopolitics & Policy");

    private static string NormalizeSourceQuality(string? value)
    {
        var normalized = value?.Trim().ToLowerInvariant() ?? "unknown";
        return normalized is "low" or "medium" or "high" ? normalized : "unknown";
    }

    private static IReadOnlyList<string> PublisherHost(string? link)
    {
        if (!Uri.TryCreate(link, UriKind.Absolute, out var uri)
            || (uri.Scheme is not ("http" or "https"))
            || !string.IsNullOrWhiteSpace(uri.UserInfo))
        {
            return [];
        }

        var host = uri.IdnHost.ToLowerInvariant();
        return [host.StartsWith("www.", StringComparison.Ordinal) ? host[4..] : host];
    }

    private static bool ContainsAny(string text, IEnumerable<string> values) =>
        values.Any(value => text.Contains(value, StringComparison.Ordinal));

    private static string Bound(string? value, int maximum) =>
        string.IsNullOrEmpty(value) || value.Length <= maximum ? value ?? "" : value[..maximum];
}
