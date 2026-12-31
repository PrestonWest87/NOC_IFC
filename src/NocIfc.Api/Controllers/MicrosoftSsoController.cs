using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using NocIfc.Api.Authentication;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/auth/microsoft")]
public sealed class MicrosoftSsoController(
    MicrosoftSsoService microsoftSso,
    MicrosoftEntraSettings settings) : ControllerBase
{
    [HttpGet("status")]
    public IActionResult Status() => Ok(new { enabled = settings.Enabled });

    [HttpGet("start")]
    [EnableRateLimiting("login")]
    public IActionResult Start()
    {
        if (!settings.Enabled)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { detail = "Microsoft sign-in is not configured." });
        }

        return Challenge(new AuthenticationProperties(), MicrosoftEntraSettings.AuthenticationScheme);
    }

    [HttpPost("exchange")]
    [EnableRateLimiting("login")]
    public async Task<IActionResult> Exchange(
        [FromBody] MicrosoftSsoExchangeRequest request,
        CancellationToken cancellationToken)
    {
        if (!settings.Enabled)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { detail = "Microsoft sign-in is not configured." });
        }

        var cookieName = MicrosoftSsoHandoffCookie.TryGetName(request.Code, out var name) ? name : null;
        var browserBinding = cookieName is null ? null : Request.Cookies[cookieName];
        var result = await microsoftSso.ExchangeAsync(request.Code, browserBinding, cancellationToken);
        if (result is null)
        {
            return BadRequest(new
            {
                detail = new
                {
                    code = "microsoft_sso_flow_invalid",
                    message = "This Microsoft sign-in flow is invalid or expired. Start again.",
                },
            });
        }

        Response.Cookies.Delete(cookieName!, MicrosoftSsoHandoffCookie.CreateDeletionOptions());
        return Ok(new LoginResponse(LoginUserResponse.From(result.User), result.Token));
    }

    [HttpPost("link")]
    [EnableRateLimiting("login")]
    public async Task<IActionResult> Link(
        [FromBody] MicrosoftSsoLinkRequest request,
        CancellationToken cancellationToken)
    {
        if (!settings.Enabled)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { detail = "Microsoft sign-in is not configured." });
        }

        var cookieName = MicrosoftSsoHandoffCookie.TryGetName(request.Code, out var name) ? name : null;
        var browserBinding = cookieName is null ? null : Request.Cookies[cookieName];
        var result = await microsoftSso.LinkAsync(
            request.Code, browserBinding, request.Username, request.Password, cancellationToken);
        if (result is null)
        {
            return BadRequest(new
            {
                detail = new
                {
                    code = "microsoft_sso_link_failed",
                    message = "The local credentials could not be verified or this Microsoft identity cannot be linked. Check the credentials or start again.",
                },
            });
        }

        Response.Cookies.Delete(cookieName!, MicrosoftSsoHandoffCookie.CreateDeletionOptions());
        return Ok(new LoginResponse(LoginUserResponse.From(result.User), result.Token));
    }
}
