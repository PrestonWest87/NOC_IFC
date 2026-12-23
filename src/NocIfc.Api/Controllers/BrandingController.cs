using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Api.Services;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/system/branding")]
public sealed class BrandingController(BrandingSettingsCommands branding) : ControllerBase
{
    /// <summary>Branding contains no secrets; the shell and sign-in page need it before they can render.</summary>
    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken cancellationToken) =>
        Ok(BrandingSettingsResponse.From(await branding.GetAsync(cancellationToken)));

    [HttpPut]
    [RequirePage("page.admin")]
    [RequireAction("tab.admin.application")]
    [RequireAction("settings.application.manage")]
    public async Task<IActionResult> Update(
        [FromBody] BrandingSettingsRequest? request,
        CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        if (request is null)
        {
            return UnprocessableEntity(new { detail = "Branding settings are required." });
        }

        try
        {
            await branding.SaveAsync(request.ToSettings(), user.Username, cancellationToken);
            return Ok(new { status = "updated" });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }
}
