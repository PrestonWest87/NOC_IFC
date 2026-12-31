namespace NocIfc.Application.Features.Identity;

/// <summary>Validated, single-tenant Microsoft Entra settings used by the API authentication handler.</summary>
public sealed record MicrosoftEntraConfiguration(
    bool Enabled,
    string TenantId,
    string ClientId,
    string ClientSecret,
    string CallbackUri)
{
    public static MicrosoftEntraConfiguration Create(
        bool enabled,
        string? tenantId,
        string? clientId,
        string? clientSecret,
        string? callbackUri)
    {
        tenantId = (tenantId ?? "").Trim();
        clientId = (clientId ?? "").Trim();
        clientSecret = (clientSecret ?? "").Trim();
        callbackUri = (callbackUri ?? "").Trim();

        if (!enabled)
        {
            return new MicrosoftEntraConfiguration(false, tenantId, clientId, clientSecret, callbackUri);
        }

        if (new[] { tenantId, clientId, clientSecret, callbackUri }.Any(string.IsNullOrEmpty))
        {
            throw new ArgumentException(
                "MICROSOFT_ENTRA_TENANT_ID, MICROSOFT_ENTRA_CLIENT_ID, MICROSOFT_ENTRA_CLIENT_SECRET, and MICROSOFT_ENTRA_REDIRECT_URI must be configured together.");
        }

        if (!Guid.TryParse(tenantId, out var tenantGuid))
        {
            throw new ArgumentException("Microsoft Entra tenant ID must be a tenant GUID.");
        }

        if (!Guid.TryParse(clientId, out var clientGuid))
        {
            throw new ArgumentException("Microsoft Entra client ID must be an application GUID.");
        }

        if (clientSecret.Length > 4096)
        {
            throw new ArgumentException("Microsoft Entra client secret must not exceed 4096 characters.");
        }

        if (callbackUri.Length > 2048
            || !Uri.TryCreate(callbackUri, UriKind.Absolute, out var parsedCallbackUri)
            || (parsedCallbackUri.Scheme != Uri.UriSchemeHttps
                && !(parsedCallbackUri.Scheme == Uri.UriSchemeHttp && parsedCallbackUri.IsLoopback))
            || parsedCallbackUri.AbsolutePath != "/api/v1/auth/microsoft/callback"
            || parsedCallbackUri.Query.Length != 0
            || parsedCallbackUri.Fragment.Length != 0
            || parsedCallbackUri.UserInfo.Length != 0)
        {
            throw new ArgumentException(
                "Microsoft Entra callback must be an absolute HTTPS URI ending in /api/v1/auth/microsoft/callback; HTTP is allowed only for localhost development.");
        }

        return new MicrosoftEntraConfiguration(
            true,
            tenantGuid.ToString("D").ToLowerInvariant(),
            clientGuid.ToString("D").ToLowerInvariant(),
            clientSecret,
            parsedCallbackUri.AbsoluteUri);
    }
}

public sealed record MicrosoftEntraActiveConfiguration(MicrosoftEntraConfiguration Settings);
