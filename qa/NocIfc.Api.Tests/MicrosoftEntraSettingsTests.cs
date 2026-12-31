using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using NocIfc.Api.Authentication;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class MicrosoftEntraSettingsTests
{
    private const string TenantId = "11111111-1111-4111-8111-111111111111";
    private const string ClientId = "33333333-3333-4333-8333-333333333333";
    private const string ObjectId = "22222222-2222-4222-8222-222222222222";
    private const string CallbackUri = "https://ifc.example.com/api/v1/auth/microsoft/callback";

    [Fact]
    public void EmptyConfigurationKeepsLocalAuthenticationOnly()
    {
        var settings = MicrosoftEntraSettings.FromConfiguration(Configuration());

        Assert.False(settings.Enabled);
    }

    [Fact]
    public void PartialConfigurationIsRejected()
    {
        var configuration = Configuration(new Dictionary<string, string?>
        {
            ["MICROSOFT_ENTRA_TENANT_ID"] = TenantId,
        });

        var error = Assert.Throws<InvalidOperationException>(
            () => MicrosoftEntraSettings.FromConfiguration(configuration));

        Assert.Contains("must be configured together", error.Message);
        Assert.DoesNotContain(TenantId, error.Message);
    }

    [Fact]
    public void CompleteSingleTenantConfigurationIsNormalized()
    {
        var settings = MicrosoftEntraSettings.FromConfiguration(Configuration(CompleteValues()));

        Assert.True(settings.Enabled);
        Assert.Equal(TenantId, settings.TenantId);
        Assert.Equal(ClientId, settings.ClientId);
        Assert.Equal(CallbackUri, settings.CallbackUri);
    }

    [Fact]
    public void TokenRedemptionUsesTheRegisteredCallbackInsteadOfTheInternalProxyUri()
    {
        var settings = MicrosoftEntraSettings.FromConfiguration(Configuration(CompleteValues()));
        var tokenRequest = new OpenIdConnectMessage
        {
            RedirectUri = "http://127.0.0.1:8101/api/v1/auth/microsoft/callback",
        };

        settings.SetTokenEndpointRedirectUri(tokenRequest);

        Assert.Equal(CallbackUri, tokenRequest.RedirectUri);
    }

    [Theory]
    [InlineData("http://ifc.example.com/api/v1/auth/microsoft/callback")]
    [InlineData("https://ifc.example.com/other/callback")]
    [InlineData("https://ifc.example.com/api/v1/auth/microsoft/callback?next=/")]
    public void UnsafeOrMismatchedCallbackUriIsRejected(string callback)
    {
        var values = CompleteValues();
        values["MICROSOFT_ENTRA_REDIRECT_URI"] = callback;

        Assert.Throws<InvalidOperationException>(
            () => MicrosoftEntraSettings.FromConfiguration(Configuration(values)));
    }

    [Fact]
    public void LocalhostCallbackMayUseHttp()
    {
        var values = CompleteValues();
        values["MICROSOFT_ENTRA_REDIRECT_URI"] = "http://localhost:8503/api/v1/auth/microsoft/callback";

        var settings = MicrosoftEntraSettings.FromConfiguration(Configuration(values));

        Assert.True(settings.Enabled);
    }

    [Fact]
    public void OnlyConfiguredTenantAndObjectIdClaimsAreAccepted()
    {
        var settings = MicrosoftEntraSettings.FromConfiguration(Configuration(CompleteValues()));
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("tid", TenantId),
            new Claim("oid", ObjectId),
            new Claim("email", "operator@example.com"),
        ], "test"));

        Assert.True(settings.TryGetIdentity(principal, out var tenantId, out var objectId));
        Assert.Equal(TenantId, tenantId);
        Assert.Equal(ObjectId, objectId);

        var wrongTenant = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("tid", "44444444-4444-4444-8444-444444444444"),
            new Claim("oid", ObjectId),
        ], "test"));
        Assert.False(settings.TryGetIdentity(wrongTenant, out _, out _));

        var emailOnly = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("tid", TenantId),
            new Claim("email", "operator@example.com"),
        ], "test"));
        Assert.False(settings.TryGetIdentity(emailOnly, out _, out _));
    }

    [Fact]
    public void HandoffCookieIsHostOnlyHttpOnlyAndBoundToTheCode()
    {
        const string code = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq";

        Assert.True(MicrosoftSsoHandoffCookie.TryGetName(code, out var cookieName));
        Assert.Equal("__Host-noc-microsoft-handoff-ABCDEFGHIJKLMNOP", cookieName);
        Assert.False(MicrosoftSsoHandoffCookie.TryGetName($"{code}=", out _));

        var options = MicrosoftSsoHandoffCookie.CreateOptions();
        Assert.Equal("/", options.Path);
        Assert.Null(options.Domain);
        Assert.True(options.HttpOnly);
        Assert.True(options.Secure);
        Assert.Equal(SameSiteMode.Strict, options.SameSite);
        Assert.Equal(TimeSpan.FromMinutes(5), options.MaxAge);
    }

    private static IConfiguration Configuration(IReadOnlyDictionary<string, string?>? values = null) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values ?? new Dictionary<string, string?>())
            .Build();

    private static Dictionary<string, string?> CompleteValues() => new()
    {
        ["MICROSOFT_ENTRA_TENANT_ID"] = TenantId,
        ["MICROSOFT_ENTRA_CLIENT_ID"] = ClientId,
        ["MICROSOFT_ENTRA_CLIENT_SECRET"] = "not-a-real-secret",
        ["MICROSOFT_ENTRA_REDIRECT_URI"] = CallbackUri,
    };
}
