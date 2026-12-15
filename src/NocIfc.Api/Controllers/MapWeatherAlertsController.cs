using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authorization;
using NocIfc.Application.Features.Regional;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/maps")]
[RequireAnyPage("Threat Telemetry", "Regional Grid", "AIOps RCA", "Resource Allocation", "Settings & Admin")]
public sealed class MapWeatherAlertsController(RegionalMapQueries regionalMapQueries) : ControllerBase
{
    [HttpGet("high-alert-weather-warnings")]
    public async Task<IActionResult> GetHighAlertWeatherWarnings(CancellationToken cancellationToken) =>
        Ok(await regionalMapQueries.GetHighAlertWeatherWarningsAsync(cancellationToken));
}
