using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;

namespace NocIfc.Tests;

// Builds users the way the RBAC conversion would: legacy grant strings map through the frozen
// RbacLegacyPermissionMap (IDs pass through), and an administrator role name expands to full access.
public static class TestIdentity
{
    public static AuthenticatedUser User(
        int id,
        string username,
        string? role,
        IEnumerable<string> pages,
        IEnumerable<string> actions,
        IEnumerable<string> siteTypes,
        string accountType = "individual")
    {
        var roles = string.IsNullOrEmpty(role) ? Array.Empty<string>() : [role];
        if (role is not null && RbacLegacyPermissionMap.AdministratorRoleNames.Contains(role.ToLowerInvariant()))
        {
            return new AuthenticatedUser(id, username, roles, PermissionCatalog.ExpandAdministrator(siteTypes), accountType);
        }
        return new AuthenticatedUser(id, username, roles, new EffectiveAccess(Map(pages.Concat(actions)), siteTypes), accountType);
    }

    // Minimal RBAC tables for tests that hand-build a schema.
    public const string RoleTablesSql = """
        CREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE role_permissions (role_id INTEGER NOT NULL, permission_id TEXT NOT NULL, PRIMARY KEY (role_id, permission_id));
        CREATE TABLE role_site_types (role_id INTEGER NOT NULL, site_type TEXT NOT NULL, PRIMARY KEY (role_id, site_type));
        CREATE TABLE user_roles (user_id INTEGER NOT NULL, role_id INTEGER NOT NULL, PRIMARY KEY (user_id, role_id));
        """;

    public static AuthenticatedUser Admin(int id = 1, string username = "admin", IEnumerable<string>? siteTypes = null) =>
        User(id, username, "admin", [], [], siteTypes ?? []);

    public static IReadOnlyList<string> Map(IEnumerable<string> grants) => grants
        .SelectMany(grant => PermissionCatalog.ContainsId(grant)
            ? [grant]
            : RbacLegacyPermissionMap.Rows.Where(row => row.LegacyKey == grant).Select(row => row.PermissionId))
        .Distinct(StringComparer.Ordinal)
        .ToArray();
}
