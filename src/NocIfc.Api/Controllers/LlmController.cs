using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Regional;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/llm")]
public sealed class LlmController(
    LlmConnectionTestCommands connections,
    ExecutiveWeatherBriefCommands weatherBriefs) : ControllerBase
{
    [HttpPost("test-connection")]
    [RequirePage("page.admin")]
    [RequireAction("tab.admin.ai-smtp")]
    [RequireAction("settings.ai-smtp.manage")]
    public async Task<IActionResult> TestConnection(
        [FromBody] LlmConnectionTestRequest request,
        CancellationToken cancellationToken) =>
        Ok(await connections.TestAsync(request.ToInput(), cancellationToken));

    [HttpPost("executive-weather-brief")]
    [RequirePage("page.regional-grid")]
    [RequireAction("tab.regional-grid.executive")]
    [RequireAction("reports.generate")]
    public async Task<IActionResult> ExecutiveWeatherBrief(
        [FromBody] ExecutiveWeatherBriefRequest? request,
        CancellationToken cancellationToken)
    {
        if (request is null)
        {
            return UnprocessableEntity(new { detail = "A weather brief request is required." });
        }
        try
        {
            var brief = await weatherBriefs.GenerateAsync(
                request.Analytics, request.P1AtRisk, cancellationToken, request.ForecastDate, request.ForecastData);
            return BriefResponse(brief, "Unable to generate weather brief.");
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }


    [HttpPost("forecast-day-brief")]
    [RequirePage("page.regional-grid")]
    [RequireAction("tab.regional-grid.executive")]
    [RequireAction("reports.generate")]
    public async Task<IActionResult> ForecastDayBrief(
        [FromBody] ForecastDayBriefRequest? request,
        CancellationToken cancellationToken)
    {
        if (request is null)
        {
            return UnprocessableEntity(new { detail = "A forecast-day brief request is required." });
        }
        try
        {
            var brief = await weatherBriefs.GenerateForecastDayAsync(
                request.Date, request.ForecastData, cancellationToken);
            return BriefResponse(brief, "Unable to generate forecast-day brief.");
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("hazard-weather-brief")]
    [RequirePage("page.regional-grid")]
    [RequireAction("tab.regional-grid.hazard")]
    [RequireAction("reports.generate")]
    public async Task<IActionResult> HazardWeatherBrief(
        [FromBody] HazardWeatherBriefRequest? request,
        CancellationToken cancellationToken)
    {
        if (request is null)
        {
            return UnprocessableEntity(new { detail = "A hazard weather brief request is required." });
        }
        try
        {
            var brief = await weatherBriefs.GenerateHazardWeatherBriefAsync(
                request.Analytics,
                request.AffectedSites,
                request.TotalIntersections,
                cancellationToken,
                request.ForecastDate,
                request.ForecastData,
                request.ForecastStatus,
                request.ForecastGeneratedAtUtc,
                request.ForecastSites,
                request.TotalForecastSites);
            return BriefResponse(brief, "Unable to generate hazard weather brief.");
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    private IActionResult BriefResponse(string? brief, string fallback)
    {
        if (string.IsNullOrEmpty(brief))
        {
            return Ok(new { brief = fallback });
        }

        const string failurePrefix = "[WARN] **AI REQUEST ERROR:**";
        if (brief.StartsWith(failurePrefix, StringComparison.Ordinal))
        {
            return StatusCode(StatusCodes.Status502BadGateway, new { detail = brief[failurePrefix.Length..].Trim() });
        }

        return Ok(new { brief });
    }
}
