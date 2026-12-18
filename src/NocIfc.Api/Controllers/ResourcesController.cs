using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Api.Services;
using NocIfc.Application.Features.Resources;
using NocIfc.Domain.Identity;

namespace NocIfc.Api.Controllers;

/// <summary>
/// Resource Allocation: equipment, field technicians, sites, and the home base. Reads need the page grant;
/// record edits need Manage Resources, assignments need Allocate or Manage Resources, and the home base needs an administrator. 404 = missing record, 422 = invalid input or unknown site/tech.
/// </summary>
[ApiController]
[Route("api/v1/resources")]
[RequirePage("page.resources")]
public sealed class ResourcesController(ResourceCommands resources) : ControllerBase
{
    private const string AllocateResources = "resources.allocate";
    private const string ManageResources = "resources.manage";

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
    /// Monitored fiber sites (scoped to the user's site types) with their Resource Allocation status, for the
    /// allocation map and site pickers. Resource Allocation keeps its own status; it never reads AIOps alerts.
    /// </summary>
    [HttpGet("sites")]
    public async Task<IActionResult> GetSites(CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        return Ok((await resources.GetSitesAsync(user, cancellationToken)).Select(ResourceSiteResponse.From).ToArray());
    }

    /// <summary>
    /// Sets the operator's status for a fiber site (DOWN, DEGRADED, or GOOD) with an optional comment. The site shows the
    /// more severe of this and its equipment's status; GOOD clears the operator's status.
    /// </summary>
    [HttpPut("sites/{id:int}/status")]
    [RequireAnyAction(AllocateResources, ManageResources)]
    public Task<IActionResult> SetSiteStatus(int id, [FromBody] ResourceSiteStatusRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(ResourceSiteResponse.From(
            await resources.SetSiteStatusAsync(id, request.Status, request.Note, actor, cancellationToken))));

    /// <summary>The Allocation board's readiness scores over the sites this user may see.</summary>
    [HttpGet("readiness")]
    public async Task<IActionResult> GetReadiness(CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        return Ok(ResourceReadinessResponse.From(await resources.GetReadinessAsync(user, cancellationToken)));
    }

    /// <summary>Status/location rules, readiness scores, and which statuses degrade a site; the UI's only copy of them.</summary>
    [HttpGet("rules")]
    public IActionResult GetRules() => Ok(ResourceRulesResponse.Current);

    /// <summary>Equipment types in list order with how many items use each; every Resource Allocation picker uses this list.</summary>
    [HttpGet("equipment-categories")]
    public async Task<IActionResult> GetEquipmentCategories(CancellationToken cancellationToken) =>
        Ok((await resources.GetEquipmentCategoriesAsync(cancellationToken)).Select(EquipmentCategoryResponse.From).ToArray());

    [HttpPost("equipment-categories")]
    [RequireAction("resources.settings.manage")]
    public Task<IActionResult> CreateEquipmentCategory([FromBody] EquipmentCategoryRequest request, CancellationToken cancellationToken) =>
        Write(async actor => StatusCode(StatusCodes.Status201Created,
            EquipmentCategoryResponse.From(await resources.CreateEquipmentCategoryAsync(request.Label, actor, cancellationToken))));

    /// <summary>Renames a type; its key, and so every item's stored type, stays the same.</summary>
    [HttpPut("equipment-categories/{key}")]
    [RequireAction("resources.settings.manage")]
    public Task<IActionResult> RenameEquipmentCategory(string key, [FromBody] EquipmentCategoryRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(EquipmentCategoryResponse.From(await resources.RenameEquipmentCategoryAsync(key, request.Label, actor, cancellationToken))));

    /// <summary>Deletes a type no equipment uses (422 while any item still has it).</summary>
    [HttpDelete("equipment-categories/{key}")]
    [RequireAction("resources.settings.manage")]
    public Task<IActionResult> DeleteEquipmentCategory(string key, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            await resources.DeleteEquipmentCategoryAsync(key, actor, cancellationToken);
            return Ok(new { status = "ok" });
        });

    /// <summary>The latest readiness brief: <c>{content, generated_at}</c>, both null before the first one.</summary>
    [HttpGet("readiness-brief")]
    public async Task<IActionResult> GetReadinessBrief([FromServices] ReadinessBriefCommands briefs, CancellationToken cancellationToken) =>
        Ok(ReadinessBriefResponse.From(await briefs.GetLatestAsync(cancellationToken)));

    /// <summary>Starts an LLM readiness brief in the background; poll <c>readiness-brief/status</c> with the returned ID.</summary>
    [HttpPost("readiness-brief/generate")]
    [RequireAnyAction(AllocateResources, ManageResources)]
    public IActionResult GenerateReadinessBrief([FromServices] DashboardBriefGenerationState generation) =>
        Ok(new { status = "started", generation_id = generation.StartReadiness().ToString() });

    [HttpGet("readiness-brief/status")]
    public IActionResult GetReadinessBriefStatus(
        [FromServices] DashboardBriefGenerationState generation, [FromQuery(Name = "generation_id")] string? generationId)
    {
        if (string.IsNullOrWhiteSpace(generationId))
        {
            return UnprocessableEntity(new { detail = "generation_id is required." });
        }
        return Guid.TryParse(generationId, out var id) && generation.GetProgress(id) is { } progress
            ? Ok(progress)
            : Ok(new { status = "unknown" });
    }

    [HttpGet("home-base")]
    public async Task<IActionResult> GetHomeBase(CancellationToken cancellationToken) =>
        Ok(HomeBaseResponse.From(await resources.GetHomeBaseAsync(cancellationToken)));

    [HttpPut("home-base")]
    [RequireAction("resources.settings.manage")]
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
