using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authorization;
using NocIfc.Application.Features.Threat;

namespace NocIfc.Api.Controllers;

/// <summary>
/// Article pin, boost, and BLUF actions, shared by the Dashboard Operational tab and the Threat Telemetry RSS tab
/// (the routes keep their original <c>/dashboard/articles</c> paths). Each action still needs its own permission.
/// </summary>
[ApiController]
[Route("api/v1/dashboard")]
// shortcut: page and tab are checked separately, so a role holding one page and the other page's tab passes; the role editor only offers tabs under their page.
[RequireAnyPage("page.dashboards", "page.threat-telemetry")]
[RequireAnyAction("tab.dashboards.operational", "tab.threat-telemetry.rss")]
public sealed class ArticleActionsController(ThreatArticleQueries articles, GenerateArticleBlufCommands blufCommands) : ControllerBase
{
    [HttpPost("articles/toggle-pin")]
    [RequireAction("threat.articles.pin")]
    public async Task<IActionResult> TogglePin(
        [FromQuery(Name = "article_id")] int articleId,
        CancellationToken cancellationToken)
    {
        await articles.TogglePinAsync(articleId, cancellationToken);
        return Ok(new { status = "ok" });
    }

    [HttpPost("articles/boost-score")]
    [RequireAction("threat.articles.boost")]
    public async Task<IActionResult> BoostScore(
        [FromQuery(Name = "article_id")] int articleId,
        [FromQuery] int amount = 15,
        CancellationToken cancellationToken = default)
    {
        try
        {
            await articles.BoostScoreAsync(articleId, amount, cancellationToken);
            return Ok(new { status = "ok" });
        }
        catch (ArgumentOutOfRangeException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("articles/generate-bluf")]
    [RequireAction("ai.functions.trigger")]
    public async Task<IActionResult> GenerateArticleBluf(
        [FromQuery(Name = "article_id")] int articleId = 0,
        CancellationToken cancellationToken = default)
    {
        if (articleId < 0)
        {
            return UnprocessableEntity(new { detail = "article_id must be non-negative." });
        }
        var result = await blufCommands.GenerateAsync(articleId, cancellationToken);
        return result.Success
            ? Ok(new { status = "ok", bluf = result.Bluf })
            : Ok(new { status = "error", message = result.Message });
    }
}
