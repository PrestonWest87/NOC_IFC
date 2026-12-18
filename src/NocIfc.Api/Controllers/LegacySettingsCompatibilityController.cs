using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/settings")]
public sealed class LegacySettingsCompatibilityController(UserDirectoryQueries users) : ControllerBase
{
    [HttpGet("users")]
    [RequireAction("tab.admin.users")]
    [RequireAction("identity.users.manage")]
    public async Task<IActionResult> GetUsers(CancellationToken cancellationToken) =>
        Ok((await users.ExecuteAsync(cancellationToken)).Select(UserDirectoryResponse.From).ToArray());
}
