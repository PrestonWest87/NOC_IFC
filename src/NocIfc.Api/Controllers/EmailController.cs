using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Email;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/email")]
public sealed class EmailController(RegionalSitrepEmailCommands sitreps, BriefBroadcastCommands briefs) : ControllerBase
{
    [HttpPost("broadcast-brief")]
    [RequireAnyPage("page.dashboards", "page.reporting")]
    [RequireAction("reports.dispatch")]
    public async Task<IActionResult> BroadcastBrief(
        [FromBody] BriefBroadcastRequest? request,
        CancellationToken cancellationToken)
    {
        if (request is null || request.Email is null)
        {
            return UnprocessableEntity(new { detail = "A brief broadcast request is required." });
        }
        try
        {
            var result = await briefs.BroadcastUnifiedAsync(request.Email, cancellationToken);
            return Ok(new { status = result.Success ? "ok" : "error", message = result.Message });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("broadcast-global-brief")]
    [RequireAnyPage("page.dashboards", "page.reporting")]
    [RequireAction("reports.dispatch")]
    public async Task<IActionResult> BroadcastGlobalBrief(
        [FromBody] BriefBroadcastRequest? request,
        CancellationToken cancellationToken)
    {
        if (request is null || request.Email is null)
        {
            return UnprocessableEntity(new { detail = "A brief broadcast request is required." });
        }
        try
        {
            var result = await briefs.BroadcastGlobalAsync(request.Email, cancellationToken);
            return Ok(new { status = result.Success ? "ok" : "error", message = result.Message });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("broadcast-internal-brief")]
    [RequireAnyPage("page.dashboards", "page.reporting")]
    [RequireAction("reports.dispatch")]
    public async Task<IActionResult> BroadcastInternalBrief(
        [FromBody] BriefBroadcastRequest? request,
        CancellationToken cancellationToken)
    {
        if (request is null || request.Email is null)
        {
            return UnprocessableEntity(new { detail = "A brief broadcast request is required." });
        }
        try
        {
            var result = await briefs.BroadcastInternalAsync(request.Email, cancellationToken);
            return Ok(new { status = result.Success ? "ok" : "error", message = result.Message });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("regional-sitrep")]
    [RequireAnyPage("page.regional-grid")]
    [RequireAction("email.send")]
    public async Task<IActionResult> SendRegionalSitrep(
        [FromBody] RegionalSitrepEmailRequest? request,
        CancellationToken cancellationToken)
    {
        if (request?.To is null)
        {
            return UnprocessableEntity(new { detail = "A sitrep email request with recipients is required." });
        }
        return await Send(() => sitreps.SendExecutiveSitrepAsync(
            request.To, request.Analytics, request.P1AtRisk, request.Briefing, request.AnalystNotes, cancellationToken));
    }


    [HttpPost("forecast-sitrep")]
    [RequireAnyPage("page.regional-grid")]
    [RequireAction("email.send")]
    public async Task<IActionResult> SendForecastSitrep(
        [FromBody] ForecastSitrepEmailRequest? request,
        CancellationToken cancellationToken)
    {
        if (request?.To is null)
        {
            return UnprocessableEntity(new { detail = "A forecast sitrep request with recipients is required." });
        }
        return await Send(() => sitreps.SendForecastDaySitrepAsync(
            request.To,
            request.Date,
            request.ForecastData,
            request.Briefing,
            request.AnalystNotes,
            cancellationToken));
    }

    [HttpPost("hazard-sitrep")]
    [RequireAnyPage("page.regional-grid")]
    [RequireAction("email.send")]
    public async Task<IActionResult> SendHazardSitrep(
        [FromBody] HazardSitrepEmailRequest? request,
        CancellationToken cancellationToken)
    {
        if (request?.To is null || request.SiteTypeScope is null
            || request.Sites is null || request.Sites.Any(site => site is null))
        {
            return UnprocessableEntity(new { detail = "A hazard sitrep request with recipients, site-type scope, and sites is required." });
        }
        var sites = request.Sites.Select(site => new HazardSitrepSite(
            site!.Site ?? "", site.Priority ?? "", site.Hazard ?? "", site.Severity ?? "",
            site.SiteType ?? "Unspecified", site.District ?? "Unknown")).ToArray();
        return await Send(() => sitreps.SendHazardSitrepAsync(
            request.To, sites, request.SiteTypeScope, cancellationToken));
    }

    private async Task<IActionResult> Send(Func<Task<NocIfc.Application.Abstractions.Email.EmailSendResult>> send)
    {
        try
        {
            var result = await send();
            return Ok(new { status = result.Success ? "ok" : "error", message = result.Message });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }
}
