using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.AIOps;
using NocIfc.Application.Features.Resources;
using NocIfc.Domain.Identity;

namespace NocIfc.Api.Controllers;

/// <summary>
/// Resource Allocation: equipment, field technicians, sites, and the home base. Reads need the page grant;
/// record edits need Manage Resources, assignments need Allocate or Manage Resources, and the home base needs an administrator. 404 = missing record, 422 = invalid input or unknown site/tech.
/// </summary>
[ApiController]
[Route("api/v1/resources")]
[RequirePage("Resource Allocation")]
public sealed class ResourcesController(ResourceCommands resources) : ControllerBase
{
    private const string AllocateResources = "Action: Allocate Resources";
    private const string ManageResources = "Action: Manage Resources";

    [HttpGet("equipment")]
    public async Task<IActionResult> GetEquipment(CancellationToken cancellationToken)
    {
        var home = await resources.GetHomeBaseAsync(cancellationToken);
        return Ok((await resources.GetEquipmentAsync(cancellationToken)).Select(entry => EquipmentResponse.From(entry, home)).ToArray());
    }

    [HttpPost("equipment")]
    [RequireAction(ManageResources)]
    public Task<IActionResult> CreateEquipment([FromBody] EquipmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var created = await resources.CreateEquipmentAsync(request.ToInput(), actor, cancellationToken);
            return StatusCode(StatusCodes.Status201Created,
                EquipmentResponse.From(created, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpPut("equipment/{id:int}")]
    [RequireAction(ManageResources)]
    public Task<IActionResult> UpdateEquipment(int id, [FromBody] EquipmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var updated = await resources.UpdateEquipmentAsync(id, request.ToInput(), actor, cancellationToken);
            return Ok(EquipmentResponse.From(updated, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpDelete("equipment/{id:int}")]
    [RequireAction(ManageResources)]
    public Task<IActionResult> DeleteEquipment(int id, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            await resources.DeleteEquipmentAsync(id, actor, cancellationToken);
            return Ok(new { status = "ok" });
        });

    /// <summary>Adds or updates equipment from CSV; nothing is deleted, and an invalid row rejects the whole file before any write.</summary>
    [HttpPost("equipment/import")]
    [RequireAction(ManageResources)]
    public Task<IActionResult> ImportEquipment([FromBody] ResourceCsvImportRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(ResourceImportResponse.From(
            await resources.ImportEquipmentAsync(request.CsvText ?? "", actor, cancellationToken))));

    [HttpGet("personnel")]
    public async Task<IActionResult> GetPersonnel(CancellationToken cancellationToken)
    {
        var home = await resources.GetHomeBaseAsync(cancellationToken);
        return Ok((await resources.GetPersonnelAsync(cancellationToken)).Select(entry => PersonnelResponse.From(entry, home)).ToArray());
    }

    [HttpPost("personnel")]
    [RequireAction(ManageResources)]
    public Task<IActionResult> CreatePersonnel([FromBody] PersonnelRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var created = await resources.CreatePersonnelAsync(request.ToInput(), actor, cancellationToken);
            return StatusCode(StatusCodes.Status201Created,
                PersonnelResponse.From(created, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpPut("personnel/{id:int}")]
    [RequireAction(ManageResources)]
    public Task<IActionResult> UpdatePersonnel(int id, [FromBody] PersonnelRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var updated = await resources.UpdatePersonnelAsync(id, request.ToInput(), actor, cancellationToken);
            return Ok(PersonnelResponse.From(updated, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    /// <summary>Deletes a tech; equipment they hold returns to the home base.</summary>
    [HttpDelete("personnel/{id:int}")]
    [RequireAction(ManageResources)]
    public Task<IActionResult> DeletePersonnel(int id, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            await resources.DeletePersonnelAsync(id, actor, cancellationToken);
            return Ok(new { status = "ok" });
        });

    /// <summary>Adds or updates techs from CSV, like the equipment import.</summary>
    [HttpPost("personnel/import")]
    [RequireAction(ManageResources)]
    public Task<IActionResult> ImportPersonnel([FromBody] ResourceCsvImportRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(ResourceImportResponse.From(
            await resources.ImportPersonnelAsync(request.CsvText ?? "", actor, cancellationToken))));

    [HttpPut("equipment/{id:int}/assignment")]
    [RequireAnyAction(AllocateResources, ManageResources)]
    public Task<IActionResult> AssignEquipment(int id, [FromBody] EquipmentAssignmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var updated = await resources.AssignEquipmentAsync(id, request.ToInput(), actor, cancellationToken);
            return Ok(EquipmentResponse.From(updated, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpPut("personnel/{id:int}/assignment")]
    [RequireAnyAction(AllocateResources, ManageResources)]
    public Task<IActionResult> AssignPersonnel(int id, [FromBody] PersonnelAssignmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var updated = await resources.AssignPersonnelAsync(id, request.ToInput(), actor, cancellationToken);
            return Ok(PersonnelResponse.From(updated, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    /// <summary>
    /// Monitored fiber sites (scoped to the user's site types) with AIOps health, and, for sites that are down, the
    /// AIOps priority and SLA, for the allocation map and site pickers. The page grant is enough: the priority does not
    /// need AIOps RCA access.
    /// </summary>
    [HttpGet("sites")]
    public async Task<IActionResult> GetSites(
        [FromServices] AiopsDashboardQueries dashboard,
        [FromServices] AiopsRcaAnalysisQueries analysis,
        CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        var board = await dashboard.GetBoardAsync(user, cancellationToken);
        // ponytail: the analysis reads the board inputs again; it runs only while some site has active issues, so idle polls stay one read.
        var anyDown = board.ActiveIssueCounts.Values.Any(count => count > 0) || board.Alerts.Any(alert => alert.MappedLocation is not null);
        var rootCauses = anyDown ? (await analysis.AnalyzeAsync(user, cancellationToken)).RootCause : null;
        return Ok(ResourceSiteResponse.From(board, rootCauses));
    }

    [HttpGet("home-base")]
    public async Task<IActionResult> GetHomeBase(CancellationToken cancellationToken) =>
        Ok(HomeBaseResponse.From(await resources.GetHomeBaseAsync(cancellationToken)));

    [HttpPut("home-base")]
    [RequireAdministrator]
    public Task<IActionResult> SetHomeBase([FromBody] HomeBaseRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(HomeBaseResponse.From(await resources.SetHomeBaseAsync(request.SiteId, actor, cancellationToken))));

    private async Task<IActionResult> Write(Func<AuthenticatedUser, Task<IActionResult>> action)
    {
        var actor = AuthenticatedUserContext.GetUser(HttpContext);
        if (actor is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            return await action(actor);
        }
        catch (KeyNotFoundException exception)
        {
            return NotFound(new { detail = exception.Message });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }
}
