using System.Collections.Generic;
using System.Linq;
using NocIfc.Domain.Dashboard;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class CisRiskAssessmentTests
{
    public static IEnumerable<object[]> CisScoreBoundaries =>
        ArticleScoringReferenceCases.CisScoreBoundaries
            .Select(testCase => new object[] { testCase.Score, testCase.ExpectedLevel });

    public static IEnumerable<object[]> CisScoreCalculations =>
        ArticleScoringReferenceCases.CisModesAndCountermeasures.Select(testCase => new object[]
        {
            testCase.Criticality,
            testCase.Lethality,
            testCase.SystemCountermeasures,
            testCase.NetworkCountermeasures,
            testCase.Mode == "hybrid" ? testCase.Offset : 0,
            testCase.ExpectedScore,
        });

    [Theory]
    [MemberData(nameof(CisScoreBoundaries))]
    public void Shared_cis_mapper_matches_every_boundary(int score, string expectedLevel)
    {
        Assert.Equal(expectedLevel, CisRiskLevelMapper.FromScore(score));
    }

    [Theory]
    [MemberData(nameof(CisScoreCalculations))]
    public void Shared_score_calculator_matches_auto_manual_hybrid_and_clamp_cases(
        int criticality,
        int lethality,
        int systemCountermeasures,
        int networkCountermeasures,
        int offset,
        int expectedScore)
    {
        Assert.Equal(expectedScore, CisRiskScoreCalculator.Calculate(
            criticality, lethality, systemCountermeasures, networkCountermeasures, offset));
    }

    [Theory]
    [InlineData(-9)]
    [InlineData(9)]
    public void Shared_cis_mapper_rejects_scores_outside_supported_range(int score)
    {
        Assert.Throws<System.ArgumentOutOfRangeException>(() => CisRiskLevelMapper.FromScore(score));
    }

    [Theory]
    [InlineData(0, 3, 3, 3)]
    [InlineData(3, 6, 3, 3)]
    [InlineData(3, 3, 0, 3)]
    [InlineData(3, 3, 3, 6)]
    public void Shared_score_calculator_rejects_out_of_range_components(
        int criticality, int lethality, int systemCountermeasures, int networkCountermeasures)
    {
        Assert.Throws<System.ArgumentOutOfRangeException>(() => CisRiskScoreCalculator.Calculate(
            criticality, lethality, systemCountermeasures, networkCountermeasures));
    }

    [Theory]
    [InlineData(0, "low")]
    [InlineData(39, "low")]
    [InlineData(40, "watch")]
    [InlineData(49, "watch")]
    [InlineData(50, "high")]
    [InlineData(79, "high")]
    [InlineData(80, "critical")]
    [InlineData(100, "critical")]
    public void Article_bands_have_non_overlapping_boundaries(double score, string expectedBand)
    {
        Assert.Equal(expectedBand, ArticleScoreBands.FromScore(score));
    }

    [Fact]
    public void Article_band_is_absent_without_a_new_method_score()
    {
        Assert.Null(ArticleScoreBands.FromScore(null));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(101)]
    public void Article_band_mapper_rejects_scores_outside_supported_range(double score)
    {
        Assert.Throws<System.ArgumentOutOfRangeException>(() => ArticleScoreBands.FromScore(score));
    }

    [Fact]
    public void Synthetic_reference_corpus_has_all_required_labels_and_pending_review()
    {
        var articles = ArticleScoringReferenceCases.Articles;
        Assert.Equal(100, articles.Count);
        Assert.All(articles, article =>
        {
            Assert.False(string.IsNullOrWhiteSpace(article.ExpectedRelevance));
            Assert.False(string.IsNullOrWhiteSpace(article.ExpectedSeverity));
            Assert.False(string.IsNullOrWhiteSpace(article.ExpectedEvidenceStrength));
            Assert.False(string.IsNullOrWhiteSpace(article.ExpectedFreshness));
            Assert.Contains(article.SourceQuality, new[] { "unknown", "low", "medium", "high" });
            Assert.Equal("synthetic-provisional; analyst review pending", article.ReviewStatus);
        });
        Assert.True(ArticleScoringReferenceCases.CisComponents.Count >= 30);
    }
}
