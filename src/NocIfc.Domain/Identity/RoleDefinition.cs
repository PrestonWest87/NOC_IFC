namespace NocIfc.Domain.Identity;

public sealed record RoleDefinition(
    int Id,
    string Name,
    IReadOnlyList<string> Permissions,
    IReadOnlyList<string> SiteTypes);
