using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Resources;
using NocIfc.Domain.Identity;

namespace NocIfc.Api.Controllers;

/// <summary>
/// Resource Management: equipment and field technicians. Reads need the page grant; every write
/// needs an administrator. 404 = missing record, 409 = delete blocked by references, 422 = invalid input.
/// </summary>
[ApiController]
[Route("api/v1/resources")]
[RequirePage("Resource Management")]
public sealed class ResourcesController(ResourceCommands resources) : ControllerBase
{
    [HttpGet("equipment")]
    public async Task<IActionResult> GetEquipment(CancellationToken cancellationToken) =>
        Ok((await resources.GetEquipmentAsync(cancellationToken)).Select(EquipmentResponse.From).ToArray());

    [HttpPost("equipment")]
    [RequireAdministrator]
    public Task<IActionResult> CreateEquipment([FromBody] EquipmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor => StatusCode(StatusCodes.Status201Created,
            EquipmentResponse.From(await resources.CreateEquipmentAsync(request.ToInput(), actor, cancellationToken))));

    [HttpPut("equipment/{id:int}")]
    [RequireAdministrator]
    public Task<IActionResult> UpdateEquipment(int id, [FromBody] EquipmentRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(EquipmentResponse.From(
            await resources.UpdateEquipmentAsync(id, request.ToInput(), actor, cancellationToken))));

    [HttpDelete("equipment/{id:int}")]
    [RequireAdministrator]
    public Task<IActionResult> DeleteEquipment(int id, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            await resources.DeleteEquipmentAsync(id, actor, cancellationToken);
            return Ok(new { status = "ok" });
        });

    [HttpGet("personnel")]
    public async Task<IActionResult> GetPersonnel(CancellationToken cancellationToken) =>
        Ok((await resources.GetPersonnelAsync(cancellationToken)).Select(PersonnelResponse.From).ToArray());

    [HttpPost("personnel")]
    [RequireAdministrator]
    public Task<IActionResult> CreatePersonnel([FromBody] PersonnelRequest request, CancellationToken cancellationToken) =>
        Write(async actor => StatusCode(StatusCodes.Status201Created,
            PersonnelResponse.From(await resources.CreatePersonnelAsync(request.ToInput(), actor, cancellationToken))));

    [HttpPut("personnel/{id:int}")]
    [RequireAdministrator]
    public Task<IActionResult> UpdatePersonnel(int id, [FromBody] PersonnelRequest request, CancellationToken cancellationToken) =>
        Write(async actor => Ok(PersonnelResponse.From(
            await resources.UpdatePersonnelAsync(id, request.ToInput(), actor, cancellationToken))));

    [HttpDelete("personnel/{id:int}")]
    [RequireAdministrator]
    public Task<IActionResult> DeletePersonnel(int id, CancellationToken cancellationToken) =>
        Write(async actor =>
        {
            await resources.DeletePersonnelAsync(id, actor, cancellationToken);
            return Ok(new { status = "ok" });
        });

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
        catch (InvalidOperationException exception)
        {
            return Conflict(new { detail = exception.Message });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }
}
