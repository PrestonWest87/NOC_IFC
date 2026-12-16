namespace NocIfc.Domain.Identity;

// The single authorization decision point shared by HTTP filters, the WebSocket hub, and
// application commands. Built once per request from the union of the user's roles; full
// administrative access is expanded to every catalog permission and site type before construction.
public sealed class EffectiveAccess
{
    public const string SystemAdmin = "system.admin";

    public static readonly EffectiveAccess None = new([], []);

    public EffectiveAccess(IEnumerable<string> permissions, IEnumerable<string> siteTypes)
    {
        Permissions = new HashSet<string>(permissions, StringComparer.Ordinal);
        SiteTypes = new HashSet<string>(siteTypes, StringComparer.Ordinal);
    }

    public IReadOnlySet<string> Permissions { get; }

    public IReadOnlySet<string> SiteTypes { get; }

    public bool IsAdministrator => Permissions.Contains(SystemAdmin);

    public bool Has(string permission) => Permissions.Contains(permission);

    public bool HasAny(params string[] permissions) => permissions.Any(Permissions.Contains);

    public bool CanAccessSiteType(string? siteType) => siteType is not null && SiteTypes.Contains(siteType);
}
