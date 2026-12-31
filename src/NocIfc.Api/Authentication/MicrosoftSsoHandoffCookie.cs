using NocIfc.Application.Features.Identity;

namespace NocIfc.Api.Authentication;

/// <summary>Stores the browser-bound proof for one OIDC-to-SPA handoff outside the URL.</summary>
public static class MicrosoftSsoHandoffCookie
{
    private const string NamePrefix = "__Host-noc-microsoft-handoff-";

    public static string GetName(string code)
    {
        if (!TryGetName(code, out var name))
        {
            throw new ArgumentException("The Microsoft handoff code is invalid.", nameof(code));
        }

        return name;
    }

    public static bool TryGetName(string? code, out string name)
    {
        name = "";
        if (code is not { Length: 43 })
        {
            return false;
        }

        foreach (var character in code)
        {
            if (!(character is >= 'A' and <= 'Z'
                  or >= 'a' and <= 'z'
                  or >= '0' and <= '9'
                  or '-' or '_'))
            {
                return false;
            }
        }

        name = NamePrefix + code[..16];
        return true;
    }

    public static CookieOptions CreateOptions() => new()
    {
        Path = "/",
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Strict,
        IsEssential = true,
        MaxAge = MicrosoftSsoService.FlowLifetime,
    };

    public static CookieOptions CreateDeletionOptions() => new()
    {
        Path = "/",
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Strict,
        IsEssential = true,
    };
}
