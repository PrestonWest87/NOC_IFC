using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Api.Authentication;

/// <summary>Registers the optional single-tenant Microsoft Entra protocol handlers and their safe handoff.</summary>
public static class MicrosoftEntraAuthenticationSetup
{
    public static void AddMicrosoftEntraAuthentication(
        this IServiceCollection services,
        MicrosoftEntraSettings settings)
    {
        services.AddSingleton(settings);
        var authentication = services.AddAuthentication();
        if (!settings.Enabled)
        {
            return;
        }

        authentication
            .AddCookie(MicrosoftEntraSettings.ExternalCookieScheme, options =>
            {
                options.Cookie.Name = "__Host-noc-microsoft-external";
                options.Cookie.Path = "/";
                options.Cookie.HttpOnly = true;
                options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                options.Cookie.SameSite = SameSiteMode.Strict;
                options.ExpireTimeSpan = TimeSpan.FromMinutes(5);
                options.SlidingExpiration = false;
            })
            .AddOpenIdConnect(MicrosoftEntraSettings.AuthenticationScheme, options =>
            {
                options.Authority = $"https://login.microsoftonline.com/{settings.TenantId}/v2.0";
                options.ClientId = settings.ClientId;
                options.ClientSecret = settings.ClientSecret;
                options.SignInScheme = MicrosoftEntraSettings.ExternalCookieScheme;
                options.CallbackPath = MicrosoftEntraSettings.CallbackPath;
                options.ResponseType = OpenIdConnectResponseType.Code;
                options.MapInboundClaims = false;
                options.SaveTokens = false;
                options.GetClaimsFromUserInfoEndpoint = false;
                options.UsePkce = true;
                options.RequireHttpsMetadata = true;
                options.BackchannelTimeout = TimeSpan.FromSeconds(30);
                options.Scope.Clear();
                options.Scope.Add("openid");
                options.Scope.Add("profile");
                options.TokenValidationParameters.ValidateIssuer = true;
                options.TokenValidationParameters.ValidateAudience = true;
                ConfigureProtocolCookies(options);
                options.Events = CreateEvents(settings);
            });
    }

    private static OpenIdConnectEvents CreateEvents(MicrosoftEntraSettings settings) => new()
    {
        OnRedirectToIdentityProvider = context =>
        {
            // X-Forwarded-Proto stays unprocessed; use the registered public URI on the authorization request.
            context.ProtocolMessage.RedirectUri = settings.CallbackUri;
            context.ProtocolMessage.Prompt = "select_account";
            return Task.CompletedTask;
        },
        OnAuthorizationCodeReceived = context =>
        {
            // The token request must use the same public URI rather than the API's internal HTTP address.
            if (context.TokenEndpointRequest is not { } tokenRequest)
            {
                context.Fail("The Microsoft authorization-code request is invalid.");
                return Task.CompletedTask;
            }

            settings.SetTokenEndpointRedirectUri(tokenRequest);
            return Task.CompletedTask;
        },
        OnTokenValidated = context =>
        {
            if (!settings.TryGetIdentity(context.Principal, out _, out _))
            {
                context.Fail("The Microsoft identity is not in the configured organization.");
            }

            return Task.CompletedTask;
        },
        OnTicketReceived = context => CompleteHandoffAsync(context, settings),
        OnRemoteFailure = context =>
        {
            RedirectMicrosoftFailure(context.Response);
            context.HandleResponse();
            return Task.CompletedTask;
        },
    };

    private static void ConfigureProtocolCookies(OpenIdConnectOptions options)
    {
        options.CorrelationCookie.Name = "__Host-noc-microsoft-correlation-";
        options.CorrelationCookie.Path = "/";
        options.CorrelationCookie.HttpOnly = true;
        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
        options.CorrelationCookie.SameSite = SameSiteMode.None;
        options.NonceCookie.Name = "__Host-noc-microsoft-nonce-";
        options.NonceCookie.Path = "/";
        options.NonceCookie.HttpOnly = true;
        options.NonceCookie.SecurePolicy = CookieSecurePolicy.Always;
        options.NonceCookie.SameSite = SameSiteMode.None;
    }

    private static async Task CompleteHandoffAsync(
        TicketReceivedContext context,
        MicrosoftEntraSettings settings)
    {
        try
        {
            if (!settings.TryGetIdentity(context.Principal, out var tenantId, out var objectId))
            {
                RedirectMicrosoftFailure(context.Response);
                context.HandleResponse();
                return;
            }

            var microsoftSso = context.HttpContext.RequestServices.GetRequiredService<MicrosoftSsoService>();
            var handoff = await microsoftSso.BeginSignInAsync(
                tenantId, objectId, context.HttpContext.RequestAborted);
            SetNoCacheHeaders(context.Response);
            context.Response.Cookies.Append(
                MicrosoftSsoHandoffCookie.GetName(handoff.Code),
                handoff.BrowserBinding,
                MicrosoftSsoHandoffCookie.CreateOptions());
            var link = handoff.RequiresLink ? "1" : "0";
            context.Response.Redirect(
                $"{MicrosoftEntraSettings.FrontendCallbackUrl}?code={Uri.EscapeDataString(handoff.Code)}&link={link}");
            context.HandleResponse();
        }
        catch (OperationCanceledException) when (context.HttpContext.RequestAborted.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>()
                .CreateLogger("MicrosoftEntra")
                .LogError(exception, "Microsoft Entra sign-in handoff failed.");
            RedirectMicrosoftFailure(context.Response);
            context.HandleResponse();
        }
    }

    private static void SetNoCacheHeaders(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store";
        response.Headers.Pragma = "no-cache";
        response.Headers["Referrer-Policy"] = "no-referrer";
    }

    private static void RedirectMicrosoftFailure(HttpResponse response)
    {
        SetNoCacheHeaders(response);
        response.Redirect($"{MicrosoftEntraSettings.FrontendCallbackUrl}?error=microsoft_signin_failed");
    }
}
