using System.Text.Json;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Api.Controllers;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class ThreatArticleContractsTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    [Fact]
    public void ArticleResponseProjectsEffectiveScoreAndExplainableAssessment()
    {
        var article = Article(new ArticleScoreAssessment(
            67, 15, 91, ArticleScoreBands.Critical, ArticleScoreStatuses.Scored,
            ArticleScoreConfidenceLevels.High, "high", 2, DateTime.UtcNow,
            [new ArticleScoreFactor(
                ArticleScoreFactorNames.LocalImpact, 90, ArticleScoreFactorEffects.Increases,
                "A named utility product is present.", ["Utility firewall is affected."])], ["example.test"]));

        using var json = JsonDocument.Parse(JsonSerializer.Serialize(ThreatArticleResponse.From(article), WebJson));
        var root = json.RootElement;
        var assessment = root.GetProperty("score_assessment");
        Assert.Equal(82, root.GetProperty("score").GetDouble());
        Assert.Equal(67, assessment.GetProperty("automated_score").GetDouble());
        Assert.Equal(15, assessment.GetProperty("manual_score_boost").GetInt32());
        Assert.Equal(91, assessment.GetProperty("legacy_score").GetDouble());
        Assert.Equal("critical", assessment.GetProperty("priority_band").GetString());
        Assert.Equal("scored", assessment.GetProperty("status").GetString());
        Assert.Equal("local_impact", assessment.GetProperty("factors")[0].GetProperty("name").GetString());
        Assert.Equal("Utility firewall is affected.", assessment.GetProperty("factors")[0].GetProperty("evidence")[0].GetString());
    }

    [Fact]
    public void LegacyArticleResponseDoesNotInventANewPriorityBand()
    {
        var article = Article(null) with { Score = 79 };
        var response = ThreatArticleResponse.From(article);

        Assert.Equal("legacy", response.ScoreAssessment.Status);
        Assert.Equal(79, response.ScoreAssessment.LegacyScore);
        Assert.Null(response.ScoreAssessment.PriorityBand);
        Assert.Null(response.ScoreAssessment.AutomatedScore);
    }

    [Fact]
    public void ArticleTriageEndpointsRetainTheirAuthorizationFilters()
    {
        var method = typeof(ThreatController).GetMethod(nameof(ThreatController.ListArticles));
        var filters = method?.GetCustomAttributes(inherit: true).ToArray() ?? [];
        var pin = typeof(ArticleActionsController).GetMethod(nameof(ArticleActionsController.TogglePin));

        Assert.Contains(filters, filter => filter is RequireActionAttribute);
        Assert.Contains(typeof(ThreatController).GetCustomAttributes(inherit: true), filter => filter is RequirePageAttribute);
        Assert.NotNull(pin);
        Assert.Contains(pin!.GetCustomAttributes(inherit: true), filter => filter is RequireActionAttribute);
        Assert.Contains(typeof(ArticleActionsController).GetCustomAttributes(inherit: true), filter => filter is RequireAnyPageAttribute);
        Assert.Contains(typeof(ArticleActionsController).GetCustomAttributes(inherit: true), filter => filter is RequireAnyActionAttribute);
    }

    private static ThreatArticle Article(ArticleScoreAssessment? assessment) => new(
        1, "Utility firewall exploited", "https://example.test/article", "CVE-2026-1234 is exploited",
        DateTime.UtcNow, "Example Feed", 82, "Cyber: Exploits & Vulns", ["cve"], false, null,
        null, null, false, DateTime.UtcNow, "complete", 1, null, null, assessment);
}
