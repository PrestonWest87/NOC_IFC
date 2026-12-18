using System.Text.Json.Serialization;
using NocIfc.Domain.Identity;

namespace NocIfc.Api.Contracts;

public sealed record LoginUserResponse(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("username")] string Username,
    [property: JsonPropertyName("roles")] IReadOnlyList<string> Roles,
    [property: JsonPropertyName("full_name")] string? FullName,
    [property: JsonPropertyName("job_title")] string? JobTitle,
    [property: JsonPropertyName("contact_info")] string? ContactInfo,
    [property: JsonPropertyName("default_shift")] string? DefaultShift,
    [property: JsonPropertyName("theme")] string? Theme,
    [property: JsonPropertyName("clock_24h")] bool Clock24h,
    [property: JsonPropertyName("account_type")] string AccountType,
    [property: JsonPropertyName("email")] string? Email,
    [property: JsonPropertyName("email_normalized")] string? EmailNormalized,
    [property: JsonPropertyName("email_verified_at")] DateTime? EmailVerifiedAt,
    [property: JsonPropertyName("is_active")] bool IsActive,
    [property: JsonPropertyName("created_at")] DateTime? CreatedAt,
    [property: JsonPropertyName("last_login_at")] DateTime? LastLoginAt,
    [property: JsonPropertyName("last_activity_at")] DateTime? LastActivityAt,
    [property: JsonPropertyName("recovery_email_status")] string RecoveryEmailStatus,
    [property: JsonPropertyName("pending_email")] string? PendingEmail,
    [property: JsonPropertyName("permissions")] IReadOnlyList<string> Permissions,
    [property: JsonPropertyName("allowed_site_types")] IReadOnlyList<string> AllowedSiteTypes,
    [property: JsonPropertyName("favorites")] IReadOnlyList<FavoriteViewBody> Favorites,
    [property: JsonPropertyName("shadow")] bool Shadow = false)
{
    // While an administrator shadows roles, roles and grants reflect the shadowed access, not the account's own.
    public LoginUserResponse WithAccess(AuthenticatedUser user) => user.IsShadow
        ? this with
        {
            Roles = user.Roles,
            Permissions = user.Access.Permissions.Order(StringComparer.Ordinal).ToArray(),
            AllowedSiteTypes = user.Access.SiteTypes.Order(StringComparer.Ordinal).ToArray(),
            Shadow = true,
        }
        : this;

    public static LoginUserResponse From(LoginUser user) => new(
        user.Id,
        user.Username,
        user.Roles,
        user.FullName,
        user.JobTitle,
        user.ContactInfo,
        user.DefaultShift,
        user.Theme,
        user.Clock24h,
        user.AccountType,
        user.Email,
        user.EmailNormalized,
        user.EmailVerifiedAt,
        user.IsActive,
        user.CreatedAt,
        user.LastLoginAt,
        user.LastActivityAt,
        user.RecoveryEmailStatus,
        user.PendingEmail,
        user.Permissions,
        user.AllowedSiteTypes,
        user.Favorites.Select(favorite => new FavoriteViewBody { To = favorite.To, Path = favorite.Path, Tab = favorite.Tab }).ToArray());
}

public sealed record LoginResponse(
    [property: JsonPropertyName("user")] LoginUserResponse User,
    [property: JsonPropertyName("token")] string Token);
