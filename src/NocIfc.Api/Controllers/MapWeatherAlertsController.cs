using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authorization;
using NocIfc.Application.Features.Regional;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/maps")]
[RequireAnyPage("page.threat-telemetry", "page.regional-grid", "page.aiops-rca", "page.resources", "page.admin")]
public sealed class MapWeatherAlertsController(RegionalMapQueries regionalMapQueries) : ControllerBase
{
    [HttpGet("high-alert-weather-warnings")]
    public async Task<IActionResult> GetHighAlertWeatherWarnings(CancellationToken cancellationToken) =>
        Ok(await regionalMapQueries.GetHighAlertWeatherWarningsAsync(cancellationToken));
}
