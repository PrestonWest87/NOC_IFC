using System.Security.Claims;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Api.Authentication;

public sealed record MicrosoftEntraSettings(
    bool Enabled,
    string TenantId,
    string ClientId,
    string ClientSecret,
    string CallbackUri)
{
    public const string AuthenticationScheme = "MicrosoftEntra";
    public const string ExternalCookieScheme = "MicrosoftEntra.External";
    public const string CallbackPath = "/api/v1/auth/microsoft/callback";
    public const string FrontendCallbackUrl = "/#/sso/callback";

    public static MicrosoftEntraSettings FromConfiguration(IConfiguration configuration)
    {
        var tenantId = configuration["MICROSOFT_ENTRA_TENANT_ID"]?.Trim() ?? "";
        var clientId = configuration["MICROSOFT_ENTRA_CLIENT_ID"]?.Trim() ?? "";
        var clientSecret = configuration["MICROSOFT_ENTRA_CLIENT_SECRET"]?.Trim() ?? "";
        var callbackUriText = configuration["MICROSOFT_ENTRA_REDIRECT_URI"]?.Trim() ?? "";
        var enabled = new[] { tenantId, clientId, clientSecret, callbackUriText }
            .Any(value => !string.IsNullOrEmpty(value));
        try
        {
            return FromStoredConfiguration(MicrosoftEntraConfiguration.Create(
                enabled, tenantId, clientId, clientSecret, callbackUriText));
        }
        catch (ArgumentException exception)
        {
            throw new InvalidOperationException(exception.Message, exception);
        }
    }

    public static MicrosoftEntraSettings FromStoredConfiguration(MicrosoftEntraConfiguration configuration)
    {
        var validated = MicrosoftEntraConfiguration.Create(
            configuration.Enabled,
            configuration.TenantId,
            configuration.ClientId,
            configuration.ClientSecret,
            configuration.CallbackUri);
        return new MicrosoftEntraSettings(
            validated.Enabled,
            validated.TenantId,
            validated.ClientId,
            validated.ClientSecret,
            validated.CallbackUri);
    }

    public MicrosoftEntraConfiguration ToConfiguration() =>
        MicrosoftEntraConfiguration.Create(Enabled, TenantId, ClientId, ClientSecret, CallbackUri);

    public bool TryGetIdentity(ClaimsPrincipal? principal, out string tenantId, out string objectId)
    {
        tenantId = "";
        objectId = "";
        if (!Enabled
            || !Guid.TryParse(principal?.FindFirst("tid")?.Value, out var tokenTenantId)
            || !Guid.TryParse(principal?.FindFirst("oid")?.Value, out var tokenObjectId)
            || !Guid.TryParse(TenantId, out var configuredTenantId)
            || tokenTenantId != configuredTenantId)
        {
            return false;
        }

        tenantId = tokenTenantId.ToString("D").ToLowerInvariant();
        objectId = tokenObjectId.ToString("D").ToLowerInvariant();
        return true;
    }

    /// <summary>Uses the registered public callback when redeeming the code behind an HTTP reverse proxy.</summary>
    public void SetTokenEndpointRedirectUri(OpenIdConnectMessage tokenRequest) =>
        tokenRequest.RedirectUri = CallbackUri;
}
