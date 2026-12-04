using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Resources;
using NocIfc.Domain.Identity;

namespace NocIfc.Api.Controllers;

/// <summary>
/// Resource Management: equipment, field technicians, and the home base. Reads need the page grant;
/// every write needs an administrator. 404 = missing record, 422 = invalid input or unknown site/tech.
/// </summary>
[ApiController]
[Route("api/v1/resources")]
[RequirePage("Resource Management")]
public sealed class ResourcesController(ResourceCommands resources) : ControllerBase
{
    [HttpGet("equipment")]
    public async Task<IActionResult> GetEquipment(CancellationToken cancellationToken)
    {
        var home = await resources.GetHomeBaseAsync(cancellationToken);
        return Ok((await resources.GetEquipmentAsync(cancellationToken)).Select(entry => EquipmentResponse.From(entry, home)).ToArray());
    }

    [HttpPost("equipment")]
    [RequireAdministrator]
    public Task<IActionResult> CreateEquipment([FromBody] EquipmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var created = await resources.CreateEquipmentAsync(request.ToInput(), actor, cancellationToken);
            return StatusCode(StatusCodes.Status201Created,
                EquipmentResponse.From(created, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpPut("equipment/{id:int}")]
    [RequireAdministrator]
    public Task<IActionResult> UpdateEquipment(int id, [FromBody] EquipmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var updated = await resources.UpdateEquipmentAsync(id, request.ToInput(), actor, cancellationToken);
            return Ok(EquipmentResponse.From(updated, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpDelete("equipment/{id:int}")]
    [RequireAdministrator]
    public Task<IActionResult> DeleteEquipment(int id, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            await resources.DeleteEquipmentAsync(id, actor, cancellationToken);
            return Ok(new { status = "ok" });
        });

    [HttpGet("personnel")]
    public async Task<IActionResult> GetPersonnel(CancellationToken cancellationToken)
    {
        var home = await resources.GetHomeBaseAsync(cancellationToken);
        return Ok((await resources.GetPersonnelAsync(cancellationToken)).Select(entry => PersonnelResponse.From(entry, home)).ToArray());
    }

    [HttpPost("personnel")]
    [RequireAdministrator]
    public Task<IActionResult> CreatePersonnel([FromBody] PersonnelRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var created = await resources.CreatePersonnelAsync(request.ToInput(), actor, cancellationToken);
            return StatusCode(StatusCodes.Status201Created,
                PersonnelResponse.From(created, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    [HttpPut("personnel/{id:int}")]
    [RequireAdministrator]
    public Task<IActionResult> UpdatePersonnel(int id, [FromBody] PersonnelRequest request, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            var updated = await resources.UpdatePersonnelAsync(id, request.ToInput(), actor, cancellationToken);
            return Ok(PersonnelResponse.From(updated, await resources.GetHomeBaseAsync(cancellationToken)));
        });

    /// <summary>Deletes a tech; equipment they hold returns to the home base.</summary>
    [HttpDelete("personnel/{id:int}")]
    [RequireAdministrator]
    public Task<IActionResult> DeletePersonnel(int id, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            await resources.DeletePersonnelAsync(id, actor, cancellationToken);
            return Ok(new { status = "ok" });
        });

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
