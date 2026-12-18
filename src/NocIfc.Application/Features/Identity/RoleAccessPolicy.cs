using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.Identity;

public static class RoleAccessPolicy
{
    public const string UserManagement = "identity.users.manage";

    // Roles DatabaseSeeder recreates on every start; deleting them would only be undone at the next restart.
    public static readonly IReadOnlySet<string> BuiltInRoleNames =
        new HashSet<string>(["admin", "analyst", "viewer", "user-admin"], StringComparer.Ordinal);

    public static bool GrantsSystemAdmin(RoleDefinition? role) =>
        role is not null && role.Permissions.Contains(EffectiveAccess.SystemAdmin, StringComparer.Ordinal);

    // Holding an elevated permission (catalog "elevated": system.admin, identity management, area moderation)
    // makes a role, and every account holding it, manageable only by full administrators.
    public static bool IsElevatedRole(RoleDefinition? role) =>
        role is not null && role.Permissions.Any(PermissionCatalog.IsElevated);

    // The single feature area a role belongs to: every permission is in that area or shared, at least one is in
    // it, and none is elevated. Roles spanning areas, or holding untagged permissions, have no area.
    public static string? AreaOf(RoleDefinition role)
    {
        if (IsElevatedRole(role))
        {
            return null;
        }
        string? found = null;
        foreach (var permission in role.Permissions)
        {
            if (PermissionCatalog.IsShared(permission))
            {
                continue;
            }
            var area = PermissionCatalog.AreaFor(permission);
            if (area is null || (found is not null && found != area))
            {
                return null;
            }
            found = area;
        }
        return found;
    }

    // Whether the actor may add or remove this role on an account (the account itself is checked separately).
    // User administrators assign any non-elevated role; an area moderator assigns only roles of their area whose
    // permissions and site types they hold themselves, so a moderator never confers more than their own access.
    public static bool CanAssign(AuthenticatedUser actor, RoleDefinition role)
    {
        if (actor.IsAdministrator)
        {
            return true;
        }
        if (IsElevatedRole(role))
        {
            return false;
        }
        if (actor.Access.Has(UserManagement))
        {
            return true;
        }
        return AreaOf(role) is { } area
               && PermissionCatalog.AdminPermissionFor(area) is { } moderator
               && actor.Access.Has(moderator)
               && role.Permissions.All(actor.Access.Has)
               && role.SiteTypes.All(actor.Access.CanAccessSiteType);
    }
}
