using NocIfc.Application.Abstractions.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.Identity;

public sealed record RoleDefinitionInput(
    string? Name,
    IReadOnlyList<string?>? Permissions,
    IReadOnlyList<string?>? SiteTypes);

public sealed class RoleCommandException(string message, int statusCode = 400, bool permissionDenied = false, string? permission = null)
    : Exception(message)
{
    public int StatusCode { get; } = statusCode;
    public bool PermissionDenied { get; } = permissionDenied;
    public string? Permission { get; } = permission;
}

public sealed class RoleCommands(
    IRoleDirectory roles,
    IRoleWriter writer,
    SiteTypeQueries siteTypes)
{
    public async Task<bool> CreateAsync(
        AuthenticatedUser actor,
        RoleDefinitionInput input,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var role = Prepare(input);
        EnsureDelegation(actor, role);
        EnsureNoNewElevated(actor, role, null);
        ValidatePermissions(role);
        var validSiteTypes = await siteTypes.ExecuteAsync(cancellationToken);
        ValidateSiteTypes(role.SiteTypes, validSiteTypes);
        return await writer.CreateAsync(role, actor.Id, cancellationToken);
    }

    public async Task<bool> UpdateAsync(
        AuthenticatedUser actor,
        string routeName,
        RoleDefinitionInput input,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        ValidateNameShape(input.Name);
        if (!string.Equals(routeName, input.Name, StringComparison.Ordinal))
        {
            throw new RoleCommandException("Role names cannot be changed here.");
        }

        var role = Prepare(input);
        EnsureDelegation(actor, role);
        var current = (await roles.GetAllAsync(cancellationToken))
            .FirstOrDefault(existing => string.Equals(existing.Name, routeName, StringComparison.Ordinal));
        if (current is null)
        {
            return false;
        }

        if (!actor.IsAdministrator && RoleAccessPolicy.GrantsSystemAdmin(current))
        {
            throw new RoleCommandException(
                "Only a full administrator can edit a role with full administrative access.", 403, permissionDenied: true);
        }

        EnsureNoNewElevated(actor, role, current);
        ValidatePermissions(role, current);
        var validSiteTypes = await siteTypes.ExecuteAsync(cancellationToken);
        ValidateSiteTypes(role.SiteTypes, validSiteTypes, current.SiteTypes);
        return await writer.UpdateAsync(role, actor.Id, cancellationToken);
    }

    // Deletes a custom role only when nothing references it, so no user's access changes silently.
    public async Task<bool> DeleteAsync(AuthenticatedUser actor, string name, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (RoleAccessPolicy.BuiltInRoleNames.Contains(name))
        {
            throw new RoleCommandException("Built-in roles are recreated at startup and cannot be deleted.");
        }
        var current = (await roles.GetAllAsync(cancellationToken))
            .FirstOrDefault(existing => string.Equals(existing.Name, name, StringComparison.Ordinal));
        if (current is null)
        {
            return false;
        }
        if (!actor.IsAdministrator && RoleAccessPolicy.GrantsSystemAdmin(current))
        {
            throw new RoleCommandException(
                "Only a full administrator can delete a role with full administrative access.", 403, permissionDenied: true,
                permission: EffectiveAccess.SystemAdmin);
        }

        var result = await writer.DeleteAsync(name, actor.Id, cancellationToken);
        return result.Status switch
        {
            RoleDeleteStatus.Deleted => true,
            RoleDeleteStatus.InUse => throw new RoleCommandException(
                $"Role '{name}' is still assigned to {result.AssignedUsers} user(s) and named by {result.PendingInvitations} pending invitation(s). Reassign or revoke them first.",
                409),
            _ => false,
        };
    }

    private static RoleDefinition Prepare(RoleDefinitionInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        ValidateNameShape(input.Name);
        var name = input.Name!.Trim();
        if (name.Length == 0)
        {
            throw new RoleCommandException("Role name must contain 1-64 characters.");
        }

        return new RoleDefinition(
            0,
            name,
            Normalize(input.Permissions),
            Normalize(input.SiteTypes));
    }

    private static void ValidateNameShape(string? name)
    {
        if (name is null || name.Length is < 1 or > 64)
        {
            throw new RoleCommandException("Role name must contain 1-64 characters.");
        }
    }

    private static IReadOnlyList<string> Normalize(IReadOnlyList<string?>? values)
    {
        if (values is null || values.Any(value => value is null))
        {
            throw new RoleCommandException("Role grants must be arrays of strings.");
        }

        return values.Select(value => value!)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }

    private static void EnsureDelegation(AuthenticatedUser actor, RoleDefinition role)
    {
        if (actor.IsAdministrator)
        {
            return;
        }

        if (!role.Permissions.All(actor.Access.Has))
        {
            throw new RoleCommandException(
                "You cannot grant permissions that your own roles do not have.", 403, permissionDenied: true);
        }
        if (!role.SiteTypes.All(actor.Access.CanAccessSiteType))
        {
            throw new RoleCommandException(
                "You cannot grant site types that your own role does not have.", 403, permissionDenied: true);
        }
    }

    // Elevated permissions (identity management, area moderation) are conferred only by full administrators,
    // even by role editors who hold them; ones a role already has may stay.
    private static void EnsureNoNewElevated(AuthenticatedUser actor, RoleDefinition role, RoleDefinition? existing)
    {
        if (actor.IsAdministrator)
        {
            return;
        }
        var added = role.Permissions.FirstOrDefault(permission =>
            PermissionCatalog.IsElevated(permission) && existing?.Permissions.Contains(permission, StringComparer.Ordinal) != true);
        if (added is not null)
        {
            throw new RoleCommandException(
                $"Only a full administrator can grant {PermissionCatalog.LabelFor(added)}.", 403, permissionDenied: true,
                permission: EffectiveAccess.SystemAdmin);
        }
    }

    // Unknown IDs the role already stores (for example from a newer backup) are preserved; only
    // newly added IDs must exist in the catalog.
    private static void ValidatePermissions(RoleDefinition role, RoleDefinition? existing = null)
    {
        var existingPermissions = existing?.Permissions.ToHashSet(StringComparer.Ordinal) ?? [];
        var unknown = role.Permissions.FirstOrDefault(value => !PermissionCatalog.ContainsId(value) && !existingPermissions.Contains(value));
        if (unknown is not null)
        {
            throw new RoleCommandException($"Role contains an unknown permission: {unknown}");
        }
    }

    private static void ValidateSiteTypes(
        IReadOnlyList<string> requested,
        IReadOnlyList<string> valid,
        IReadOnlyList<string>? existing = null)
    {
        var validValues = valid.ToHashSet(StringComparer.Ordinal);
        if (existing is not null)
        {
            validValues.UnionWith(existing);
        }
        if (requested.Any(value => !validValues.Contains(value)))
        {
            throw new RoleCommandException("Role contains an unknown site type.");
        }
    }
}
