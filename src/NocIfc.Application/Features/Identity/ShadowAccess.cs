using NocIfc.Application.Abstractions.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.Identity;

// Lets a full administrator preview the application as the union of chosen roles without an account holding
// them. Shadowing only narrows the session: requests from anyone without system.admin are left untouched, and
// actions still run (and are audited) as the administrator, limited to the shadowed access.
public sealed class ShadowAccess(IRoleDirectory roles, SiteTypeQueries siteTypes)
{
    public const string Header = "X-Shadow-Roles";
    private const int MaxRoles = 32;

    // `requested` is a comma-separated list of URI-escaped role names; unknown names are ignored.
    public async Task<AuthenticatedUser> ApplyAsync(AuthenticatedUser user, string? requested, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(requested) || !user.IsAdministrator)
        {
            return user;
        }
        var names = requested.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(Uri.UnescapeDataString).Take(MaxRoles).ToHashSet(StringComparer.Ordinal);
        var chosen = (await roles.GetAllAsync(cancellationToken)).Where(role => names.Contains(role.Name)).ToArray();
        var access = chosen.Any(RoleAccessPolicy.GrantsSystemAdmin)
            ? PermissionCatalog.ExpandAdministrator(await siteTypes.ExecuteAsync(cancellationToken))
            : new EffectiveAccess(chosen.SelectMany(role => role.Permissions), chosen.SelectMany(role => role.SiteTypes));
        return user with { Roles = chosen.Select(role => role.Name).ToArray(), Access = access, IsShadow = true };
    }
}
