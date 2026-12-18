using System.Text.Json.Serialization;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Api.Contracts;

public sealed record RoleResponse(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("permissions")] IReadOnlyList<string> Permissions,
    [property: JsonPropertyName("site_types")] IReadOnlyList<string> SiteTypes,
    [property: JsonPropertyName("unknown_permissions")] IReadOnlyList<string> UnknownPermissions)
{
    public static RoleResponse From(RoleDefinition role) => new(
        role.Id,
        role.Name,
        role.Permissions,
        role.SiteTypes,
        role.Permissions.Where(permission => !PermissionCatalog.ContainsId(permission)).ToArray());
}
