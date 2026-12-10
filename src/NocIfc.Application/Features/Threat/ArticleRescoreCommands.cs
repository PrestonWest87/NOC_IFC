using System.Text.Json;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

public sealed record ArticleRescoreDryRunResult(
    int CandidateCount,
    int LegacyScoreCount,
    int LegacyStatusCount,
    int UnscoredCount);

public sealed record ArticleRescoreResult(
    int ProcessedCount,
    int ScoredCount,
    int UncertainCount,
    int UnscoredCount,
    int RemainingCount);

public sealed class ArticleRescoreCommands(IArticleRescoreStore articles, IRssSettingsStore settings)
{
    public const int BatchSize = 100;

    public async Task<ArticleRescoreDryRunResult> DryRunAsync(CancellationToken cancellationToken)
    {
        var counts = await articles.GetRescoreCountsAsync(ArticleScorer.MethodVersion, cancellationToken);
        return new ArticleRescoreDryRunResult(
            counts.CandidateCount, counts.LegacyScoreCount, counts.LegacyStatusCount, counts.UnscoredCount);
    }

    public async Task<ArticleRescoreResult> ApplyAsync(bool maintenanceConfirmed, CancellationToken cancellationToken)
    {
        if (!maintenanceConfirmed)
        {
            throw new InvalidOperationException(
                "Run a verified backup and stop API, Worker, and Webhook writers before applying the rescore.");
        }

        var catalog = await settings.GetCatalogAsync(cancellationToken);
        var weights = catalog.Keywords
            .Where(keyword => !string.IsNullOrWhiteSpace(keyword.Word))
            .OrderBy(keyword => keyword.Id)
            .Select(keyword => new KeywordWeight(keyword.Word, keyword.Weight ?? 0))
            .ToArray();
        var sourceQuality = BuildSourceQuality(catalog.Feeds);
        var processed = 0;
        var scored = 0;
        var uncertain = 0;
        var unscored = 0;
        var afterId = 0;

        while (true)
        {
            var batch = await articles.GetRescoreBatchAsync(
                afterId, ArticleScorer.MethodVersion, BatchSize, cancellationToken);
            if (batch.Count == 0) break;

            var now = DateTime.UtcNow;
            var updates = new ArticleRescoreUpdate[batch.Count];
            for (var index = 0; index < batch.Count; index++)
            {
                var candidate = batch[index];
                var quality = sourceQuality.GetValueOrDefault(candidate.Source ?? "unknown") ?? "unknown";
                var assessment = Score(candidate, quality, weights, now);
                var legacyScore = candidate.LegacyScore ?? candidate.Score;
                if (assessment.Status is ArticleScoreStatuses.Scored or ArticleScoreStatuses.Uncertain)
                {
                    assessment = assessment with
                    {
                        ManualScoreBoost = candidate.ManualScoreBoost,
                        LegacyScore = legacyScore,
                    };
                    if (candidate.ManualScoreBoost > 0)
                    {
                        var factors = assessment.Factors
                            .Where(factor => factor.Name != ArticleScoreFactorNames.ManualBoost)
                            .Take(9)
                            .Append(new ArticleScoreFactor(
                                ArticleScoreFactorNames.ManualBoost,
                                candidate.ManualScoreBoost,
                                ArticleScoreFactorEffects.Increases,
                                "Operator-applied boost preserved during rescore.",
                                []))
                            .ToArray();
                        assessment = assessment with { Factors = factors };
                    }
                    var effectiveScore = Math.Min(100, assessment.AutomatedScore!.Value + candidate.ManualScoreBoost);
                    var details = new ArticleScoreDetails(
                        assessment.Confidence,
                        assessment.SourceQuality,
                        assessment.MethodVersion,
                        assessment.PublisherHosts ?? [],
                        assessment.Factors);
                    var detailsJson = JsonSerializer.Serialize(details, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                    if (detailsJson.Length > 16_384)
                    {
                        assessment = Unscored(assessment.SourceQuality);
                        updates[index] = UnscoredUpdate(candidate, legacyScore);
                        unscored++;
                    }
                    else
                    {
                        updates[index] = new ArticleRescoreUpdate(
                            candidate.Id,
                            assessment.AutomatedScore,
                            effectiveScore,
                            legacyScore,
                            assessment.Status,
                            ArticleScorer.MethodVersion,
                            assessment.AssessedAt,
                            detailsJson,
                            ArticleScoreBands.FromScore(effectiveScore) is ArticleScoreBands.High or ArticleScoreBands.Critical);
                        if (assessment.Status == ArticleScoreStatuses.Scored) scored++;
                        else uncertain++;
                    }
                }
                else
                {
                    updates[index] = UnscoredUpdate(candidate, legacyScore);
                    unscored++;
                }
            }

            await articles.ApplyRescoreBatchAsync(updates, cancellationToken);
            processed += updates.Length;
            afterId = batch[^1].Id;
        }

        var remaining = await articles.GetRescoreCountsAsync(ArticleScorer.MethodVersion, cancellationToken);
        return new ArticleRescoreResult(processed, scored, uncertain, unscored, remaining.CandidateCount);
    }

    private static ArticleScoreAssessment Score(
        ArticleRescoreCandidate article,
        string sourceQuality,
        IReadOnlyList<KeywordWeight> weights,
        DateTime nowUtc)
    {
        try
        {
            return ArticleScorer.Score(
                article.Title, article.Summary, article.Link, article.PublishedDate,
                article.Category, sourceQuality, weights, nowUtc).Assessment;
        }
        catch (Exception)
        {
            return Unscored(sourceQuality);
        }
    }

    private static ArticleRescoreUpdate UnscoredUpdate(ArticleRescoreCandidate article, double? legacyScore) => new(
        article.Id, null, null, legacyScore, ArticleScoreStatuses.Unscored, null, null, null, false);

    private static ArticleScoreAssessment Unscored(string sourceQuality) => new(
        null, 0, null, null, ArticleScoreStatuses.Unscored, ArticleScoreConfidenceLevels.Unknown,
        sourceQuality, null, null, []);

    private static IReadOnlyDictionary<string, string> BuildSourceQuality(IReadOnlyList<FeedSourceEntry> feeds) =>
        feeds.Where(feed => !string.IsNullOrWhiteSpace(feed.Name))
            .GroupBy(feed => feed.Name!, StringComparer.OrdinalIgnoreCase)
            .Where(group => group.Count() == 1)
            .ToDictionary(
                group => group.Key,
                group => group.Single().ReliabilityTier ?? "unknown",
                StringComparer.OrdinalIgnoreCase);
}
