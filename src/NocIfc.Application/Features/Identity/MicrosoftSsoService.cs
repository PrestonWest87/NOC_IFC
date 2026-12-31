using NocIfc.Application.Abstractions.Identity;

namespace NocIfc.Application.Features.Identity;

public sealed record MicrosoftSsoHandoff(string Code, string BrowserBinding, bool RequiresLink);

public sealed class MicrosoftSsoService(
    IMicrosoftSsoStore microsoftSso,
    IAuthenticationStore authenticationStore,
    IPasswordVerifier passwords,
    AuthenticationService authentication)
{
    public static readonly TimeSpan FlowLifetime = TimeSpan.FromMinutes(5);
    public const int MaximumLinkAttempts = 5;

    public async Task<MicrosoftSsoHandoff> BeginSignInAsync(
        string tenantId,
        string objectId,
        CancellationToken cancellationToken)
    {
        var normalizedTenantId = NormalizeGuid(tenantId, nameof(tenantId));
        var normalizedObjectId = NormalizeGuid(objectId, nameof(objectId));
        var code = CapabilityTokenHash.CreateToken();
        var browserBinding = CapabilityTokenHash.CreateToken();
        var now = DateTime.UtcNow;
        var requiresLink = await microsoftSso.CreateFlowAsync(
            CapabilityTokenHash.Sha256(code),
            CapabilityTokenHash.Sha256(browserBinding),
            normalizedTenantId,
            normalizedObjectId,
            now,
            now.Add(FlowLifetime),
            cancellationToken);
        return new MicrosoftSsoHandoff(code, browserBinding, requiresLink);
    }

    public async Task<LoginResult?> ExchangeAsync(
        string? code,
        string? browserBinding,
        CancellationToken cancellationToken)
    {
        var codeHash = HashHandoffToken(code);
        var browserBindingHash = HashHandoffToken(browserBinding);
        if (codeHash is null || browserBindingHash is null)
        {
            return null;
        }

        var token = CapabilityTokenHash.CreateToken();
        var userId = await microsoftSso.RedeemForSessionAsync(
            codeHash,
            browserBindingHash,
            CapabilityTokenHash.Sha256(token),
            DateTime.UtcNow,
            cancellationToken);
        return userId is null
            ? null
            : await CompleteSessionAsync(userId.Value, token, cancellationToken);
    }

    public async Task<LoginResult?> LinkAsync(
        string? code,
        string? browserBinding,
        string? username,
        string? password,
        CancellationToken cancellationToken)
    {
        var codeHash = HashHandoffToken(code);
        var browserBindingHash = HashHandoffToken(browserBinding);
        if (codeHash is null
            || browserBindingHash is null
            || string.IsNullOrWhiteSpace(username)
            || string.IsNullOrEmpty(password))
        {
            return null;
        }

        var now = DateTime.UtcNow;
        var credential = await authenticationStore.FindCredentialsAsync(username.Trim(), cancellationToken);
        if (credential is null
            || !credential.IsActive
            || string.IsNullOrEmpty(credential.PasswordHash)
            || !passwords.Verify(password, credential.PasswordHash))
        {
            await microsoftSso.RecordFailedLinkAttemptAsync(
                codeHash, browserBindingHash, now, MaximumLinkAttempts, cancellationToken);
            return null;
        }

        var token = CapabilityTokenHash.CreateToken();
        var userId = await microsoftSso.LinkAndCreateSessionAsync(
            codeHash,
            browserBindingHash,
            credential,
            CapabilityTokenHash.Sha256(token),
            now,
            MaximumLinkAttempts,
            cancellationToken);
        return userId is null
            ? null
            : await CompleteSessionAsync(userId.Value, token, cancellationToken);
    }

    private async Task<LoginResult?> CompleteSessionAsync(
        int userId,
        string token,
        CancellationToken cancellationToken)
    {
        var user = await authentication.GetCurrentUserAsync(userId, cancellationToken);
        if (user is null)
        {
            await authentication.RevokeSessionAsync(userId, token, cancellationToken);
            return null;
        }

        return new LoginResult(user, token);
    }

    private static string NormalizeGuid(string value, string parameterName)
    {
        if (!Guid.TryParse(value, out var id))
        {
            throw new ArgumentException("Microsoft identity values must be GUIDs.", parameterName);
        }

        return id.ToString("D").ToLowerInvariant();
    }

    private static string? HashHandoffToken(string? token)
    {
        if (token is not { Length: 43 })
        {
            return null;
        }

        foreach (var character in token)
        {
            if (!(character is >= 'A' and <= 'Z'
                  or >= 'a' and <= 'z'
                  or >= '0' and <= '9'
                  or '-' or '_'))
            {
                return null;
            }
        }

        return CapabilityTokenHash.Sha256(token);
    }
}
