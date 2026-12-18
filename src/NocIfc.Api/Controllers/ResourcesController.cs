using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Api.Services;
using NocIfc.Application.Features.Resources;
using NocIfc.Domain.Identity;

namespace NocIfc.Api.Controllers;

/// <summary>
/// Resource Allocation: equipment, field technicians, sites, and the home base. Record reads need the page and a tab
/// that shows them (the board and both record tabs share sites, equipment, and techs), or Manage Resource Allocation
/// Settings for the Administration section; the readiness brief needs its own tab. Record edits need Manage Resources,
/// assignments need Allocate or Manage Resources, and categories and the home base need Manage Resource Allocation Settings.
/// 404 = missing record, 422 = invalid input or unknown site/tech.
/// </summary>
[ApiController]
[Route("api/v1/resources")]
public sealed class ResourcesController(ResourceCommands resources) : ControllerBase
{
    private const string Page = "page.resources";
    private const string AllocateResources = "resources.allocate";
    private const string ManageResources = "resources.manage";
    private const string SettingsArea = "resources.settings.manage";
    private const string BoardTab = "tab.resources.board";
    private const string BriefTab = "tab.resources.brief";
    private const string EquipmentTab = "tab.resources.equipment";
    private const string PersonnelTab = "tab.resources.personnel";

    [HttpGet("equipment")]
    [RequireAny(Page, SettingsArea)]
    [RequireAny(BoardTab, EquipmentTab, PersonnelTab, SettingsArea)]
    public async Task<IActionResult> GetEquipment(CancellationToken cancellationToken)
    {
        var home = await resources.GetHomeBaseAsync(cancellationToken);
        return Ok((await resources.GetEquipmentAsync(cancellationToken)).Select(entry => EquipmentResponse.From(entry, home)).ToArray());
    }

    [HttpPost("equipment")]
    [RequirePage(Page)]
    [RequireAction(ManageResources)]
    public Task<IActionResult> CreateEquipment([FromBody] EquipmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var created = await resources.CreateEquipmentAsync(request.ToInput(), actor, cancellationToken);
            return StatusCode(StatusCodes.Status201Created,
                EquipmentResponse.From(created, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpPut("equipment/{id:int}")]
    [RequirePage(Page)]
    [RequireAction(ManageResources)]
    public Task<IActionResult> UpdateEquipment(int id, [FromBody] EquipmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var updated = await resources.UpdateEquipmentAsync(id, request.ToInput(), actor, cancellationToken);
            return Ok(EquipmentResponse.From(updated, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpDelete("equipment/{id:int}")]
    [RequirePage(Page)]
    [RequireAction(ManageResources)]
    public Task<IActionResult> DeleteEquipment(int id, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            await resources.DeleteEquipmentAsync(id, actor, cancellationToken);
            return Ok(new { status = "ok" });
        });

    /// <summary>Adds or updates equipment from CSV; nothing is deleted, and an invalid row rejects the whole file before any write.</summary>
    [HttpPost("equipment/import")]
    [RequirePage(Page)]
    [RequireAction(ManageResources)]
    public Task<IActionResult> ImportEquipment([FromBody] ResourceCsvImportRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(ResourceImportResponse.From(
            await resources.ImportEquipmentAsync(request.CsvText ?? "", actor, cancellationToken))));

    [HttpGet("personnel")]
    [RequireAny(Page, SettingsArea)]
    [RequireAny(BoardTab, EquipmentTab, PersonnelTab, SettingsArea)]
    public async Task<IActionResult> GetPersonnel(CancellationToken cancellationToken)
    {
        var home = await resources.GetHomeBaseAsync(cancellationToken);
        return Ok((await resources.GetPersonnelAsync(cancellationToken)).Select(entry => PersonnelResponse.From(entry, home)).ToArray());
    }

    [HttpPost("personnel")]
    [RequirePage(Page)]
    [RequireAction(ManageResources)]
    public Task<IActionResult> CreatePersonnel([FromBody] PersonnelRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var created = await resources.CreatePersonnelAsync(request.ToInput(), actor, cancellationToken);
            return StatusCode(StatusCodes.Status201Created,
                PersonnelResponse.From(created, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpPut("personnel/{id:int}")]
    [RequirePage(Page)]
    [RequireAction(ManageResources)]
    public Task<IActionResult> UpdatePersonnel(int id, [FromBody] PersonnelRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var updated = await resources.UpdatePersonnelAsync(id, request.ToInput(), actor, cancellationToken);
            return Ok(PersonnelResponse.From(updated, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    /// <summary>Deletes a tech; equipment they hold returns to the home base.</summary>
    [HttpDelete("personnel/{id:int}")]
    [RequirePage(Page)]
    [RequireAction(ManageResources)]
    public Task<IActionResult> DeletePersonnel(int id, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            await resources.DeletePersonnelAsync(id, actor, cancellationToken);
            return Ok(new { status = "ok" });
        });

    /// <summary>Adds or updates techs from CSV, like the equipment import.</summary>
    [HttpPost("personnel/import")]
    [RequirePage(Page)]
    [RequireAction(ManageResources)]
    public Task<IActionResult> ImportPersonnel([FromBody] ResourceCsvImportRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(ResourceImportResponse.From(
            await resources.ImportPersonnelAsync(request.CsvText ?? "", actor, cancellationToken))));

    [HttpPut("equipment/{id:int}/assignment")]
    [RequirePage(Page)]
    [RequireAnyAction(AllocateResources, ManageResources)]
    public Task<IActionResult> AssignEquipment(int id, [FromBody] EquipmentAssignmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var updated = await resources.AssignEquipmentAsync(id, request.ToInput(), actor, cancellationToken);
            return Ok(EquipmentResponse.From(updated, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpPut("personnel/{id:int}/assignment")]
    [RequirePage(Page)]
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
    [RequireAny(Page, SettingsArea)]
    [RequireAny(BoardTab, EquipmentTab, PersonnelTab, SettingsArea)]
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
    [RequirePage(Page)]
    [RequireAnyAction(AllocateResources, ManageResources)]
    public Task<IActionResult> SetSiteStatus(int id, [FromBody] ResourceSiteStatusRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(ResourceSiteResponse.From(
            await resources.SetSiteStatusAsync(id, request.Status, request.Note, actor, cancellationToken))));

    /// <summary>The Allocation board's readiness scores over the sites this user may see.</summary>
    [HttpGet("readiness")]
    [RequirePage(Page)]
    [RequireAction(BoardTab)]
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
    [RequireAny(Page, SettingsArea)]
    [RequireAny(BoardTab, EquipmentTab, PersonnelTab, SettingsArea)]
    public IActionResult GetRules() => Ok(ResourceRulesResponse.Current);

    /// <summary>Equipment types in list order with how many items use each; every Resource Allocation picker uses this list.</summary>
    [HttpGet("equipment-categories")]
    [RequireAny(Page, SettingsArea)]
    [RequireAny(BoardTab, EquipmentTab, SettingsArea)]
    public async Task<IActionResult> GetEquipmentCategories(CancellationToken cancellationToken) =>
        Ok((await resources.GetEquipmentCategoriesAsync(cancellationToken)).Select(EquipmentCategoryResponse.From).ToArray());

    [HttpPost("equipment-categories")]
    [RequireAction(SettingsArea)]
    public Task<IActionResult> CreateEquipmentCategory([FromBody] EquipmentCategoryRequest request, CancellationToken cancellationToken) =>
        Write(async actor => StatusCode(StatusCodes.Status201Created,
            EquipmentCategoryResponse.From(await resources.CreateEquipmentCategoryAsync(request.Label, actor, cancellationToken))));

    /// <summary>Renames a type; its key, and so every item's stored type, stays the same.</summary>
    [HttpPut("equipment-categories/{key}")]
    [RequireAction(SettingsArea)]
    public Task<IActionResult> RenameEquipmentCategory(string key, [FromBody] EquipmentCategoryRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(EquipmentCategoryResponse.From(await resources.RenameEquipmentCategoryAsync(key, request.Label, actor, cancellationToken))));

    /// <summary>Deletes a type no equipment uses (422 while any item still has it).</summary>
    [HttpDelete("equipment-categories/{key}")]
    [RequireAction(SettingsArea)]
    public Task<IActionResult> DeleteEquipmentCategory(string key, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            await resources.DeleteEquipmentCategoryAsync(key, actor, cancellationToken);
            return Ok(new { status = "ok" });
        });

    /// <summary>The latest readiness brief: <c>{content, generated_at}</c>, both null before the first one.</summary>
    [HttpGet("readiness-brief")]
    [RequirePage(Page)]
    [RequireAction(BriefTab)]
    public async Task<IActionResult> GetReadinessBrief([FromServices] ReadinessBriefCommands briefs, CancellationToken cancellationToken) =>
        Ok(ReadinessBriefResponse.From(await briefs.GetLatestAsync(cancellationToken)));

    /// <summary>Starts an LLM readiness brief in the background; poll <c>readiness-brief/status</c> with the returned ID.</summary>
    [HttpPost("readiness-brief/generate")]
    [RequirePage(Page)]
    [RequireAction(BriefTab)]
    [RequireAction("reports.generate")]
    public IActionResult GenerateReadinessBrief([FromServices] DashboardBriefGenerationState generation) =>
        Ok(new { status = "started", generation_id = generation.StartReadiness().ToString() });

    [HttpGet("readiness-brief/status")]
    [RequirePage(Page)]
    [RequireAction(BriefTab)]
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
    [RequireAny(Page, SettingsArea)]
    [RequireAny(BoardTab, BriefTab, EquipmentTab, PersonnelTab, SettingsArea)]
    public async Task<IActionResult> GetHomeBase(CancellationToken cancellationToken) =>
        Ok(HomeBaseResponse.From(await resources.GetHomeBaseAsync(cancellationToken)));

    [HttpPut("home-base")]
    [RequireAction(SettingsArea)]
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
