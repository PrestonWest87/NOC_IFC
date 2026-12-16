namespace NocIfc.Domain.Identity;

public sealed record UserAdminTarget(
    int Id,
    string Username,
    IReadOnlyList<string> Roles,
    string AccountType,
    string? Email,
    bool EmailVerified);
