namespace NocIfc.Domain.Identity;

public sealed record AuthenticatedUser(
    int Id,
    string Username,
    IReadOnlyList<string> Roles,
    EffectiveAccess Access,
    string AccountType = "individual",
    bool IsShadow = false)
{
    public bool IsAdministrator => Access.IsAdministrator;
}
