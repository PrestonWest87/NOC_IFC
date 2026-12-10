using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/settings")]
public sealed class LegacySettingsCompatibilityController(UserDirectoryQueries users, RoleQueries roles) : ControllerBase
{
    [HttpGet("users")]
    [RequireAction("tab.admin.users")]
    [RequireAction("identity.users.manage")]
    public async Task<IActionResult> GetUsers(CancellationToken cancellationToken)
    {
        var elevatedRoles = await roles.ElevatedRoleNamesAsync(cancellationToken);
        return Ok((await users.ExecuteAsync(cancellationToken))
            .Select(entry => UserDirectoryResponse.From(entry, entry.Roles.Any(elevatedRoles.Contains), fullDetail: true)).ToArray());
    }
}
