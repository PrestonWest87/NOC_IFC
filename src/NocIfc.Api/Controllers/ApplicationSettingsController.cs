using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/application-settings")]
[RequirePage("page.admin")]
[RequireAction("tab.admin.application")]
public sealed class ApplicationSettingsController(
    ApplicationSettingsCommands settings,
    RiskScoringCommands riskScoring,
    OperationalIntegrationSettingsCommands integrations,
    FiberNetworkDatabaseSettingsCommands fiberNetworkDatabase,
    SchedulerSettingsCommands scheduler) : ControllerBase
{
    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }

        var result = await settings.GetAsync(user, cancellationToken);
        return result is null
            ? Ok(new { public_app_url = "", tech_stack = "", monitored_asns = "" })
            : Ok(ApplicationSettingsResponse.From(result));
    }

    [HttpPut]
    [RequireAction("settings.application.manage")]
    public async Task<IActionResult> Update(
        [FromBody] ApplicationSettingsUpdateRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            await settings.SaveAsync(request.ToUpdate(), cancellationToken);
            return Ok(new { status = "updated" });
        }
        catch (ArgumentException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }

    [HttpGet("risk-scoring")]
    public async Task<IActionResult> GetRiskScoring(CancellationToken cancellationToken)
    {
        var result = await riskScoring.GetAsync(cancellationToken);
        return result is null ? Ok(new { }) : Ok(RiskScoringSettingsResponse.From(result));
    }

    [HttpPut("risk-scoring")]
    [RequireAction("risk.scoring.manage")]
    public async Task<IActionResult> UpdateRiskScoring(
        [FromBody] RiskScoringSettingsRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            await riskScoring.UpdateAsync(request.ToSettings(), cancellationToken);
            return Ok(new { status = "updated" });
        }
        catch (ArgumentException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }

    [HttpGet("integrations")]
    [RequireAction("settings.application.manage")]
    public async Task<IActionResult> GetIntegrations(CancellationToken cancellationToken)
    {
        var result = await integrations.GetAsync(cancellationToken);
        return Ok(IntegrationSettingsResponse.From(result));
    }

    [HttpPut("integrations")]
    [RequireAction("settings.application.manage")]
    public async Task<IActionResult> UpdateIntegrations(
        [FromBody] IntegrationSettingsUpdateRequest request,
        CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            await integrations.SaveAsync(request.ToUpdate(), user.Id, cancellationToken);
            return Ok(new { status = "updated" });
        }
        catch (ArgumentException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }

    [HttpGet("fiber-network-database")]
    public async Task<IActionResult> GetFiberNetworkDatabase(CancellationToken cancellationToken) =>
        Ok(FiberNetworkDatabaseSettingsResponse.From(await fiberNetworkDatabase.GetAsync(cancellationToken)));

    [HttpPut("fiber-network-database/connection")]
    [RequireAction("settings.application.manage")]
    public async Task<IActionResult> UpdateFiberNetworkDatabaseConnection(
        [FromBody] FiberNetworkDatabaseConnectionRequest request,
        CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            await fiberNetworkDatabase.SaveConnectionAsync(request.ToUpdate(), user.Id, user.Username, cancellationToken);
            return Ok(new { status = "updated" });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("fiber-network-database/test-connection")]
    [RequireAction("settings.application.manage")]
    public async Task<IActionResult> TestFiberNetworkDatabaseConnection(CancellationToken cancellationToken)
    {
        if (AuthenticatedUserContext.GetUser(HttpContext) is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        return Ok(SqlServerConnectionTestResponse.From(await fiberNetworkDatabase.TestConnectionAsync(cancellationToken)));
    }

    [HttpPost("fiber-network-database/discover-columns")]
    [RequireAction("settings.application.manage")]
    public async Task<IActionResult> DiscoverFiberNetworkDatabaseColumns(
        [FromBody] FiberNetworkTableNameRequest request,
        CancellationToken cancellationToken)
    {
        if (AuthenticatedUserContext.GetUser(HttpContext) is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            var result = await fiberNetworkDatabase.DiscoverColumnsAsync(
                request.SchemaName,
                request.TableName,
                cancellationToken);
            return Ok(SqlServerColumnDiscoveryResponse.From(result));
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPut("fiber-network-database/tables")]
    [RequireAction("settings.application.manage")]
    public async Task<IActionResult> UpdateFiberNetworkDatabaseTables(
        [FromBody] FiberNetworkTablesUpdateRequest request,
        CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        if (request.Tables is null)
        {
            return UnprocessableEntity(new { detail = "tables must be an array." });
        }
        try
        {
            await fiberNetworkDatabase.SaveTablesAsync(
                request.Tables.Select(table => table.ToDefinition()).ToArray(),
                user.Id,
                user.Username,
                cancellationToken);
            return Ok(new { status = "updated" });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpGet("scheduler")]
    public async Task<IActionResult> GetScheduler(CancellationToken cancellationToken) =>
        Ok(SchedulerSettingsResponse.From(await scheduler.GetAsync(cancellationToken)));

    [HttpPatch("scheduler/jobs/{jobKey}")]
    [RequireAction("settings.scheduler.manage")]
    public async Task<IActionResult> UpdateSchedulerJob(
        string jobKey,
        [FromBody] SchedulerUpdateRequest request,
        CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            var result = await scheduler.SaveAsync(
                jobKey,
                request.ToUpdate(),
                user.Username,
                user.Id,
                cancellationToken);
            return Ok(SchedulerUpdateResponse.From(result));
        }
        catch (ArgumentException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }
}
