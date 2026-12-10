using System.Text.Json;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.Identity;

// Adapter for contracts/permission_catalog.json. Every entry has a stable "id" (what roles store and
// code checks) and a "key" (the display label, free to rename).
public static class PermissionCatalog
{
    private static readonly IReadOnlyDictionary<string, string> TabGroupPages = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["dashboard"] = "page.dashboards",
        ["threatTelemetry"] = "page.threat-telemetry",
        ["regionalGrid"] = "page.regional-grid",
        ["threatHunting"] = "page.threat-hunting",
        ["aiopsRca"] = "page.aiops-rca",
        ["shiftLogbook"] = "page.shift-logbook",
        ["reporting"] = "page.reporting",
        ["resources"] = "page.resources",
        ["settings"] = "page.admin",
    };

    // UI tabs outside the catalog's tab grants that need an area permission to open.
    private static readonly IReadOnlyDictionary<(string Page, string Tab), string> RestrictedTabs =
        new Dictionary<(string, string), string>
        {
            [("page.admin", "resources")] = "resources.settings.manage",
            [("page.operational-email", "templates")] = "email.templates.manage",
            [("page.operational-email", "signatures")] = "email.templates.manage",
        };

    private sealed record Entry(string Id, string Label, string Kind, string? Route, string? Page, string? Tab);

    private static readonly JsonDocument Document = Load();
    private static readonly Entry[] Entries = BuildEntries();
    private static readonly Dictionary<string, Entry> ById = Entries.ToDictionary(e => e.Id, StringComparer.Ordinal);
    private static readonly string[] AllIdsValue = Entries.Select(e => e.Id).ToArray();
    private static readonly string[] PageIdsValue = Entries.Where(e => e.Kind == "page").Select(e => e.Id).ToArray();

    public static JsonElement Value => Document.RootElement;
    public static IReadOnlyList<string> AllIds => AllIdsValue;
    public static IReadOnlyList<string> PageIds => PageIdsValue;

    public static bool ContainsId(string id) => ById.ContainsKey(id);

    public static bool IsPage(string id) => ById.TryGetValue(id, out var entry) && entry.Kind == "page";

    public static string LabelFor(string id) => ById.TryGetValue(id, out var entry) ? entry.Label : id;

    public static string KindFor(string id) => ById.TryGetValue(id, out var entry) ? entry.Kind : "action";

    public static string? PageIdForLabel(string label) =>
        Entries.FirstOrDefault(e => e.Kind == "page" && string.Equals(e.Label, label, StringComparison.Ordinal))?.Id;

    public static string? RouteForPage(string pageId) => ById.TryGetValue(pageId, out var entry) ? entry.Route : null;

    public static bool HasTabGrants(string pageId) => Entries.Any(e => e.Kind == "tab" && e.Page == pageId);

    public static bool ContainsTabForPage(string pageId, string tabId) =>
        ById.TryGetValue(tabId, out var entry) && entry.Kind == "tab" && entry.Page == pageId;

    // The area permission needed to open a restricted UI tab, or null when the tab is not restricted.
    public static string? RestrictedTabPermission(string pageId, string tabValue) =>
        RestrictedTabs.TryGetValue((pageId, tabValue), out var permission) ? permission : null;

    // Full administrative access expands to every catalog permission.
    public static EffectiveAccess ExpandAdministrator(IEnumerable<string> siteTypes) => new(AllIdsValue, siteTypes);

    private static Entry[] BuildEntries()
    {
        var root = Document.RootElement;
        var entries = new List<Entry>();
        foreach (var page in root.GetProperty("pages").EnumerateArray())
        {
            entries.Add(new Entry(Id(page), Key(page), "page", page.GetProperty("route").GetString(), null, null));
        }
        foreach (var action in root.GetProperty("actions").EnumerateArray())
        {
            entries.Add(new Entry(Id(action), Key(action), "action", null, null, null));
        }
        foreach (var group in root.GetProperty("tabs").EnumerateObject())
        {
            var page = TabGroupPages[group.Name];
            foreach (var tab in group.Value.EnumerateArray())
            {
                entries.Add(new Entry(Id(tab), Key(tab), "tab", null, page, tab.GetProperty("tab").GetString()));
            }
        }
        return entries.ToArray();
    }

    private static string Id(JsonElement item) => item.GetProperty("id").GetString()!;

    private static string Key(JsonElement item) => item.GetProperty("key").GetString()!;

    private static JsonDocument Load()
    {
        using var stream = typeof(PermissionCatalog).Assembly
            .GetManifestResourceStream("NocIfc.Application.permission_catalog.json")
            ?? throw new InvalidOperationException("Embedded permission catalog is missing.");
        return JsonDocument.Parse(stream);
    }
}
