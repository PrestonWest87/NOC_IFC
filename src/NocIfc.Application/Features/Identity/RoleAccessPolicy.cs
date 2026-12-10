using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.Identity;

public static class RoleAccessPolicy
{
    // Holding any of these makes a role (and its users) manageable only by full administrators.
    private static readonly HashSet<string> ElevatedPermissions = new(StringComparer.Ordinal)
    {
        EffectiveAccess.SystemAdmin,
        "identity.users.manage",
        "identity.roles.manage",
        "identity.roles.delete",
        "identity.recovery.review",
        "identity.recovery-email.approve",
    };

    // Roles DatabaseSeeder recreates on every start; deleting them would only be undone at the next restart.
    public static readonly IReadOnlySet<string> BuiltInRoleNames =
        new HashSet<string>(["admin", "analyst", "viewer", "user-admin"], StringComparer.Ordinal);

    public static bool GrantsSystemAdmin(RoleDefinition? role) =>
        role is not null && role.Permissions.Contains(EffectiveAccess.SystemAdmin, StringComparer.Ordinal);

    public static bool IsElevatedRole(RoleDefinition? role) =>
        role is not null && role.Permissions.Any(ElevatedPermissions.Contains);
}
