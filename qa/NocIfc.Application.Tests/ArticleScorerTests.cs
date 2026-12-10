using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class ArticleScorerTests
{
    [Fact]
    public void KeywordOnlyHistoricalAndOpinionMentionsStayOutOfHighPriorityBands()
    {
        var result = ArticleScorer.Score(
            "Opinion: ransomware is a metaphor for market volatility",
            "This is commentary, not a report of malware or an incident.",
            "https://www.example.test/opinion",
            DateTime.UtcNow,
            "General",
            "unknown",
            [new KeywordWeight("ransomware", 100)],
            DateTime.UtcNow);

        Assert.Equal(ArticleScoreStatuses.Uncertain, result.Assessment.Status);
        Assert.InRange(result.Assessment.AutomatedScore!.Value, 0, 39);
        Assert.Equal(ArticleScoreBands.Low, result.Assessment.PriorityBand);
        Assert.Equal("example.test", Assert.Single(result.Assessment.PublisherHosts!));
    }

    [Fact]
    public void CriticalInfrastructureExploitationGetsBoundedExplanationAndFactors()
    {
        var now = DateTime.UtcNow;
        var result = ArticleScorer.Score(
            "CISA confirms actively exploited CVE-2026-1234 in a utility SCADA gateway",
            "Authorities report the affected control center and outage impact.",
            "https://advisories.example.test/cve-2026-1234",
            now,
            "ICS/OT & SCADA",
            "high",
            [new KeywordWeight("scada", 10), new KeywordWeight("exploited", 15)],
            now);

        Assert.Equal(ArticleScoreStatuses.Scored, result.Assessment.Status);
        Assert.InRange(result.Assessment.AutomatedScore!.Value, 80, 100);
        Assert.Equal(ArticleScoreBands.Critical, result.Assessment.PriorityBand);
        Assert.Equal(ArticleScoreConfidenceLevels.High, result.Assessment.Confidence);
        Assert.Equal(ArticleScorer.MethodVersion, result.Assessment.MethodVersion);
        Assert.InRange(result.Assessment.Factors.Count, 5, 10);
        Assert.All(result.Assessment.Factors, factor =>
        {
            Assert.InRange(factor.Reason.Length, 0, 256);
            Assert.All(factor.Evidence, evidence => Assert.InRange(evidence.Length, 0, 256));
        });
    }

    [Fact]
    public void UnknownSourceAndPublicationFreshnessAreNeutral()
    {
        var result = ArticleScorer.Score(
            "Researchers discuss an unexploited flaw in a common server product",
            "No evidence of active exploitation or local deployment.",
            "https://research.example.test/advisory",
            null,
            "Cyber: Exploits & Vulns",
            "unknown",
            [],
            DateTime.UtcNow);

        var source = Assert.Single(result.Assessment.Factors, factor => factor.Name == ArticleScoreFactorNames.SourceQuality);
        var freshness = Assert.Single(result.Assessment.Factors, factor => factor.Name == ArticleScoreFactorNames.Freshness);
        Assert.Equal(50, source.Value);
        Assert.Equal(50, freshness.Value);
        Assert.Equal(ArticleScoreFactorEffects.Neutral, source.Effect);
        Assert.Equal(ArticleScoreFactorEffects.Neutral, freshness.Effect);
    }

    [Fact]
    public void EmptyArticleTextRemainsAvailableAsUnscored()
    {
        var result = ArticleScorer.Score("", "", "https://feed.example.test/1", null, "General", "unknown", [], DateTime.UtcNow);

        Assert.Equal(ArticleScoreStatuses.Unscored, result.Assessment.Status);
        Assert.Null(result.Assessment.AutomatedScore);
        Assert.Null(result.Assessment.PriorityBand);
        Assert.Null(result.Assessment.MethodVersion);
    }
}
