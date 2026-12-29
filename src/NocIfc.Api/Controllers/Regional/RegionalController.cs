using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using System.Text.Json.Nodes;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Regional;
using NocIfc.Application.Features.Identity;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Api.Controllers.Regional;

[ApiController]
[Route("api/v1/regional")]
[RequirePage("page.regional-grid")]
public sealed class RegionalController(
    FacilityDirectoryCommands facilities,
    SiteTypeQueries siteTypes,
    RegionalWeatherPreferenceCommands weatherPreferences,
    RegionalDataQueries regionalData,
    RegionalForecastQueries forecasts,
    RegionalWildfireQueries wildfireData,
    RegionalMapQueries mapQueries,
    RegionalHazardSyncCommands hazardSync) : ControllerBase
{
    [HttpGet("locations")]
    [RequireAnyAction(
        "tab.regional-grid.geospatial",
        "tab.regional-grid.executive",
        "tab.regional-grid.hazard",
        "tab.regional-grid.matrix",
        "tab.regional-grid.alerts",
        "tab.regional-grid.atmos")]
    public async Task<IActionResult> GetLocations(CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        var locations = await facilities.GetLocationsAsync(user, cancellationToken);
        return Ok(locations.Select(MonitoredLocationResponse.From).ToArray());
    }

    [HttpGet("geojson")]
    [RequireAnyAction(
        "tab.regional-grid.geospatial",
        "tab.regional-grid.executive",
        "tab.regional-grid.hazard",
        "tab.regional-grid.alerts",
        "tab.regional-grid.atmos")]
    public async Task<IActionResult> GetGeoJson(
        [FromQuery] string? layers,
        [FromQuery] string? bbox,
        CancellationToken cancellationToken)
    {
        try
        {
            return Ok(await regionalData.GetGeoJsonAsync(layers, bbox, cancellationToken));
        }
        catch (ArgumentException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }

    [HttpGet("weather-alerts-log")]
    [RequireAction("tab.regional-grid.alerts")]
    public async Task<IActionResult> GetWeatherAlertsLog(CancellationToken cancellationToken) =>
        Ok(await regionalData.GetWeatherAlertsLogAsync(cancellationToken));

    [HttpGet("forecast")]
    [RequireAction("tab.regional-grid.atmos")]
    public async Task<IActionResult> GetForecast(
        [FromQuery] double lat = 34.8,
        [FromQuery] double lon = -92.2,
        CancellationToken cancellationToken = default)
    {
        try
        {
            return Ok(await forecasts.GetAsync(lat, lon, cancellationToken));
        }
        catch (ArgumentOutOfRangeException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpGet("outlook")]
    [RequireAnyAction("tab.regional-grid.executive", "tab.regional-grid.hazard")]
    public async Task<IActionResult> GetOutlook(CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        var authorizedLocations = await facilities.GetLocationsAsync(user, cancellationToken);
        return Ok(await forecasts.GetOutlookAsync(authorizedLocations, cancellationToken));
    }

    [HttpGet("wildfires")]
    [RequireAction("tab.regional-grid.geospatial")]
    public async Task<IActionResult> GetWildfires(
        [FromQuery] string? bbox,
        CancellationToken cancellationToken)
    {
        try
        {
            return Ok(await wildfireData.GetAsync(bbox, cancellationToken));
        }
        catch (ArgumentException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }

    [HttpPost("compile-map")]
    [RequireAnyAction(
        "tab.regional-grid.geospatial",
        "tab.regional-grid.executive",
        "tab.regional-grid.hazard",
        "tab.regional-grid.matrix",
        "tab.regional-grid.alerts",
        "tab.regional-grid.atmos")]
    public async Task<IActionResult> CompileMap(
        [FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)] JsonObject? data,
        CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        var authorizedLocations = await facilities.GetLocationsAsync(user, cancellationToken);
        try
        {
            return Ok(await mapQueries.CompileAsync(data, authorizedLocations, cancellationToken));
        }
        catch (ArgumentException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }

    [HttpPost("sync-hazards")]
    [RequireAnyAction(
        "tab.regional-grid.geospatial",
        "tab.regional-grid.executive",
        "tab.regional-grid.hazard")]
    [RequireAction("data.sync")]
    public async Task<IActionResult> SyncHazards(CancellationToken cancellationToken)
    {
        try
        {
            var result = await hazardSync.ExecuteAsync(cancellationToken);
            return result.Success ? Ok(result.Body) : StatusCode(StatusCodes.Status502BadGateway, result.Body);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return StatusCode(StatusCodes.Status502BadGateway, new { detail = "Regional hazard sync failed." });
        }
    }

    [HttpGet("site-types")]
    public async Task<IActionResult> GetSiteTypes(CancellationToken cancellationToken) =>
        Ok(await siteTypes.ExecuteAsync(cancellationToken));

    [HttpGet("weather-prefs")]
    [RequireAction("tab.regional-grid.atmos")]
    public async Task<IActionResult> GetWeatherPreferences(CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        return Ok(await weatherPreferences.GetAsync(user.Username, cancellationToken));
    }

    [HttpPost("weather-prefs")]
    [RequireAction("tab.regional-grid.atmos")]
    public async Task<IActionResult> SetWeatherPreferences(
        [FromBody] List<string?>? alerts,
        CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        if (alerts?.Any(alert => alert is null) == true)
        {
            return UnprocessableEntity(new { detail = "alerts must contain only strings." });
        }
        await weatherPreferences.ReplaceAsync(
            user.Username,
            alerts?.Select(alert => alert!).ToArray() ?? [],
            cancellationToken);
        return Ok(new { status = "ok" });
    }
}
