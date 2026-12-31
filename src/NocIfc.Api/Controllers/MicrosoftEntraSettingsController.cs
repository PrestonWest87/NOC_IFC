using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Api.Controllers;

[ApiController]
public sealed class MicrosoftEntraSettingsController(MicrosoftEntraSettingsCommands settings) : ControllerBase
{
    [HttpGet("/api/v1/settings/auth/microsoft")]
    [RequirePage("page.admin")]
    [RequireAction("tab.admin.auth")]
    public async Task<IActionResult> Get(CancellationToken cancellationToken)
    {
        SetNoStore();
        return Ok(MicrosoftEntraSettingsResponse.From(await settings.GetAsync(cancellationToken)));
    }

    [HttpPost("/api/v1/admin/auth/microsoft")]
    [RequirePage("page.admin")]
    [RequireAction("tab.admin.auth")]
    [RequireAction("settings.auth.manage")]
    public async Task<IActionResult> Save(
        [FromBody] MicrosoftEntraSettingsUpdateRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            SetNoStore();
            var result = await settings.SaveAsync(request.ToUpdate(), cancellationToken);
            return Ok(MicrosoftEntraSettingsResponse.From(result));
        }
        catch (ArgumentException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }

    private void SetNoStore() => Response.Headers.CacheControl = "no-store";
}
