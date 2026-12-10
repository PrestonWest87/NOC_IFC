using NocIfc.Application.Abstractions.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.Identity;

public sealed class RoleQueries(IRoleDirectory roles)
{
    public async Task<IReadOnlyList<RoleDefinition>> ListAssignableRolesAsync(
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var available = await roles.GetAllAsync(cancellationToken);
        return available.Where(role => RoleAccessPolicy.CanAssign(actor, role)).ToArray();
    }

    // Accounts holding one of these roles are manageable only by full administrators.
    public async Task<IReadOnlySet<string>> ElevatedRoleNamesAsync(CancellationToken cancellationToken) =>
        (await roles.GetAllAsync(cancellationToken)).Where(RoleAccessPolicy.IsElevatedRole)
            .Select(role => role.Name).ToHashSet(StringComparer.Ordinal);

    public async Task<IReadOnlyList<RoleDefinition>> ListRoleDefinitionsAsync(
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var available = await roles.GetAllAsync(cancellationToken);
        return actor.IsAdministrator
            ? available
            : available.Where(role => !RoleAccessPolicy.GrantsSystemAdmin(role)).ToArray();
    }
}
