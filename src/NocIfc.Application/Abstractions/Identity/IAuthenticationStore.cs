using NocIfc.Domain.Identity;

namespace NocIfc.Application.Abstractions.Identity;

public interface IAuthenticationStore
{
    Task<LoginCredential?> FindCredentialsAsync(string username, CancellationToken cancellationToken);
    Task<LoginUser?> CreateSessionAsync(
        LoginCredential credential,
        string sessionTokenHash,
        DateTime now,
        CancellationToken cancellationToken);
    Task<LoginUser?> GetCurrentUserAsync(int userId, CancellationToken cancellationToken);
    Task RevokeSessionAsync(int userId, string sessionTokenHash, CancellationToken cancellationToken);
    Task<bool> UpdateThemeAsync(int userId, string theme, CancellationToken cancellationToken);
    Task<bool> UpdateClockFormatAsync(int userId, bool clock24h, CancellationToken cancellationToken);
    Task<bool> UpdateFavoritesAsync(int userId, IReadOnlyList<FavoriteView> favorites, CancellationToken cancellationToken);
    Task<string?> GetPasswordHashAsync(int userId, CancellationToken cancellationToken);
    Task<bool> UpdateProfileAsync(
        int userId,
        string fullName,
        string jobTitle,
        string contactInfo,
        string defaultShift,
        string? expectedPasswordHash,
        string? newPasswordHash,
        CancellationToken cancellationToken);
    Task<RegistrationInviteInfo?> GetRegistrationInviteAsync(
        string tokenHash,
        DateTime now,
        CancellationToken cancellationToken);
    Task<LoginUser?> CompleteRegistrationAsync(
        string tokenHash,
        string passwordHash,
        string fullName,
        string jobTitle,
        string contactInfo,
        string defaultShift,
        string theme,
        string sessionTokenHash,
        DateTime now,
        CancellationToken cancellationToken);
}
