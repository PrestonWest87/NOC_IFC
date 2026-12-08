using System.Globalization;
using System.Text;
using NocIfc.Domain.Resources;

namespace NocIfc.Application.Features.Resources;

/// <summary>One readiness category: points scored out of the items counted.</summary>
public sealed record ReadinessScore(double Points, int Total)
{
    public int? Percent => Total == 0 ? null : (int)Math.Round(100 * Points / Total, MidpointRounding.AwayFromZero);
}

/// <summary>
/// The Allocation board's readiness, computed on the server for the readiness brief. Matches <c>readiness()</c> in
/// web/src/pages/resources/resources.ts. Two pooled scores: Deployable readiness over movable equipment (READY 1, other counted statuses 0)
/// and every tech including off duty (AVAILABLE 1, EN_ROUTE 0.5, otherwise 0); Site readiness over effective fiber-site status
/// (GOOD 1, DEGRADED 0.5, DOWN 0) and permanent installs (READY 1, other statuses 0). Movable UNAVAILABLE equipment is excluded;
/// FAILED equipment counts at 0. Equipment failure at a site or a deployed permanent install degrades an otherwise-good site.
/// </summary>
public sealed record ResourceReadiness(
    ReadinessScore Deployable, ReadinessScore Site, ReadinessScore Equipment, ReadinessScore Personnel, ReadinessScore Sites,
    ReadinessScore Installed, string Facts)
{
    /// <summary>Movable equipment outside the deployable pool because it is held by an outside custodian.</summary>
    public static readonly IReadOnlyList<string> UncountedStatuses = ["UNAVAILABLE"];

    /// <summary>A permanent install scores 1 when READY; DEPLOYED means in use and scores 0.</summary>
    public static bool InstallReady(string status) => status == "READY";

    /// <summary>Manual DOWN or DEGRADED is retained; equipment-derived degradation applies to otherwise-good sites.</summary>
    public static string EffectiveSiteStatus(ResourceSiteEntry site, IReadOnlyList<EquipmentEntry> equipment)
    {
        if (site.Status != "GOOD") return site.Status;
        return equipment.Any(item => EquipmentSiteId(item) == site.Id
            && (item.Status == "FAILED" || item.IsPermanent && item.Status == "DEPLOYED")) ? "DEGRADED" : "GOOD";
    }

    private static int? EquipmentSiteId(EquipmentEntry item) => item.LocationKind switch
    {
        "SITE" => item.SiteId,
        "TECH" when item.TechSiteKind == "SITE" => item.TechSiteId,
        _ => null,
    };

    private static readonly Dictionary<string, double> SiteScore = new(StringComparer.Ordinal) { ["GOOD"] = 1, ["DEGRADED"] = 0.5, ["DOWN"] = 0 };

    public static ResourceReadiness Build(
        IReadOnlyList<EquipmentEntry> equipment, IReadOnlyList<PersonnelEntry> personnel, IReadOnlyList<ResourceSiteEntry> sites, HomeBase home,
        IReadOnlyList<EquipmentCategoryEntry> categories)
    {
        var labels = categories.ToDictionary(category => category.Key, category => category.Label, StringComparer.Ordinal);
        string Label(string key) => labels.GetValueOrDefault(key, key);
        var allMovable = equipment.Where(item => !item.IsPermanent).ToArray();
        var movable = allMovable.Where(item => !UncountedStatuses.Contains(item.Status)).ToArray();
        var permanent = equipment.Where(item => item.IsPermanent).ToArray();
        int Tally(string status) => allMovable.Count(item => item.Status == status);
        var equipmentScore = new ReadinessScore(movable.Count(item => item.Status == "READY"), movable.Length);
        var personnelScore = new ReadinessScore(personnel.Sum(tech => tech.Status switch
        {
            "AVAILABLE" => 1d,
            "EN_ROUTE" => 0.5d,
            _ => 0d,
        }), personnel.Count);
        var effectiveSites = sites.Select(site => site with { EffectiveStatus = EffectiveSiteStatus(site, equipment) }).ToArray();
        var siteScore = new ReadinessScore(effectiveSites.Sum(site => SiteScore.GetValueOrDefault(site.EffectiveStatus)), effectiveSites.Length);
        var installedScore = new ReadinessScore(permanent.Count(item => InstallReady(item.Status)), permanent.Length);
        var deployable = new ReadinessScore(equipmentScore.Points + personnelScore.Points, equipmentScore.Total + personnelScore.Total);
        var siteReadiness = new ReadinessScore(siteScore.Points + installedScore.Points, siteScore.Total + installedScore.Total);

        // Equipment carried by a tech counts at the tech's site; permanent installs appear in degraded-site facts, not as allocations.
        var techsAt = personnel.Where(tech => tech.SiteKind == "SITE" && tech.SiteId is not null).ToLookup(tech => tech.SiteId!.Value);
        var allItemsAt = equipment.Select(item => (item, site: EquipmentSiteId(item)))
            .Where(pair => pair.site is not null).ToLookup(pair => pair.site!.Value, pair => pair.item);
        var movableItemsAt = allMovable.Select(item => (item, site: EquipmentSiteId(item)))
            .Where(pair => pair.site is not null).ToLookup(pair => pair.site!.Value, pair => pair.item);

        var text = new StringBuilder();
        text.AppendLine(CultureInfo.InvariantCulture, $"Home base: {home.Name}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Deployable readiness (movable equipment and weighted techs): {Describe(deployable)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Site readiness (fiber sites and permanent installs): {Describe(siteReadiness)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Equipment readiness: {Describe(equipmentScore)} movable items Ready. {Counts(movable.Select(item => item.Status), ["READY", "DEPLOYED", "MAINTENANCE", "FAILED"])}. FAILED scores 0; UNAVAILABLE items are excluded.");
        text.AppendLine(CultureInfo.InvariantCulture, $"Movable equipment not counted: {Tally("UNAVAILABLE")} UNAVAILABLE (with an outside custodian).");
        text.AppendLine(CultureInfo.InvariantCulture, $"Permanent install readiness: {Describe(installedScore)} READY for use; DEPLOYED means in use and scores 0. {Counts(permanent.Select(item => item.Status), ["READY", "DEPLOYED", "MAINTENANCE", "FAILED"])}.");
        // Every configured type, in admin list order, including types with no items yet; then any unlisted key.
        foreach (var key in categories.Select(category => category.Key).Concat(equipment.Select(item => item.Category)).Distinct(StringComparer.Ordinal))
        {
            var items = movable.Where(item => item.Category == key).ToArray();
            var installed = permanent.Where(item => item.Category == key).ToArray();
            var failed = allMovable.Count(item => item.Category == key && item.Status == "FAILED");
            var unavailable = allMovable.Count(item => item.Category == key && item.Status == "UNAVAILABLE");
            var note = string.Concat(failed == 0 ? "" : $"; {failed} failed (counted at 0)", unavailable == 0 ? "" : $"; {unavailable} unavailable, not counted",
                installed.Length == 0 ? "" : $"; {installed.Count(item => InstallReady(item.Status))} of {installed.Length} permanent installs ready");
            text.AppendLine(items.Length == 0
                ? $"  {Label(key)}: no movable items{note}"
                : string.Create(CultureInfo.InvariantCulture, $"  {Label(key)}: {items.Count(item => item.Status == "READY")} of {items.Length} Ready ({items.Count(item => item.Status == "DEPLOYED")} deployed, {items.Count(item => item.Status == "MAINTENANCE")} in maintenance{note})"));
        }
        text.AppendLine(CultureInfo.InvariantCulture, $"Tech readiness: {Describe(personnelScore)} weighted points (AVAILABLE=1, EN_ROUTE=0.5, COMMITTED=0, OFF_DUTY=0). Status counts: {Counts(personnel.Select(tech => tech.Status), ["AVAILABLE", "EN_ROUTE", "COMMITTED", "OFF_DUTY"])}.");
        text.AppendLine(CultureInfo.InvariantCulture, $"Fiber site readiness: {Describe(siteScore)}. {Counts(effectiveSites.Select(site => site.EffectiveStatus), ["DOWN", "DEGRADED", "GOOD"])}.");

        text.AppendLine().AppendLine("Fiber sites that are DOWN or DEGRADED (and the resources at each):");
        var notGood = effectiveSites.Where(site => site.EffectiveStatus != "GOOD")
            .OrderBy(site => site.EffectiveStatus == "DOWN" ? 0 : 1).ThenBy(site => site.Name, StringComparer.OrdinalIgnoreCase).ToArray();
        if (notGood.Length == 0) text.AppendLine("- none");
        foreach (var site in notGood)
        {
            var here = techsAt[site.Id].Select(tech => $"tech {tech.Name} ({tech.Status})")
                .Concat(allItemsAt[site.Id].Select(item => $"{item.Name} ({item.Status})")).ToArray();
            var statusOrigin = site.EffectiveStatus == site.Status
                ? (site.UpdatedBy is null ? "" : $" set by {site.UpdatedBy}")
                : $" (equipment-derived; manual {site.Status})";
            text.AppendLine(CultureInfo.InvariantCulture, $"- {site.Name} [{site.EffectiveStatus}]{statusOrigin}: {(here.Length == 0 ? "NO RESOURCES ASSIGNED" : string.Join(", ", here))}");
        }

        text.AppendLine().AppendLine("GOOD fiber sites that still have resources assigned:");
        var lingering = effectiveSites.Where(site => site.EffectiveStatus == "GOOD" && (techsAt[site.Id].Any() || movableItemsAt[site.Id].Any())).ToArray();
        if (lingering.Length == 0) text.AppendLine("- none");
        foreach (var site in lingering)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"- {site.Name}: {string.Join(", ", techsAt[site.Id].Select(tech => $"tech {tech.Name} ({tech.Status})").Concat(movableItemsAt[site.Id].Select(item => $"{item.Name} ({item.Status})")))}");
        }

        text.AppendLine().AppendLine("Movable equipment that is not Ready (FAILED and UNAVAILABLE included):");
        var notReady = allMovable.Where(item => item.Status != "READY").ToArray();
        if (notReady.Length == 0) text.AppendLine("- none");
        foreach (var item in notReady)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"- {item.Name} ({Label(item.Category)}) [{item.Status}] at {Location(item, home)}: {item.StatusDescription}");
        }

        text.AppendLine().AppendLine("Permanent installs not ready (DEPLOYED means in use):");
        var notReadyInstalls = permanent.Where(item => !InstallReady(item.Status)).ToArray();
        if (notReadyInstalls.Length == 0) text.AppendLine("- none");
        foreach (var item in notReadyInstalls)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"- {item.Name} ({Label(item.Category)}) [{item.Status}] at {item.SiteName}: {item.StatusDescription}");
        }

        text.AppendLine().AppendLine("Techs:");
        if (personnel.Count == 0) text.AppendLine("- none");
        foreach (var tech in personnel)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"- {tech.Name} [{tech.Status}] at {(tech.SiteKind == "SITE" ? tech.SiteName : home.Name)}");
        }
        return new ResourceReadiness(deployable, siteReadiness, equipmentScore, personnelScore, siteScore, installedScore, text.ToString());
    }

    private static string Describe(ReadinessScore score) => score.Percent is { } percent
        ? string.Create(CultureInfo.InvariantCulture, $"{percent}% ({score.Points:0.#} of {score.Total})")
        : "n/a (nothing to count)";

    private static string Counts(IEnumerable<string> values, IReadOnlyList<string> order)
    {
        var counts = values.GroupBy(value => value, StringComparer.Ordinal).ToDictionary(group => group.Key, group => group.Count(), StringComparer.Ordinal);
        return string.Join(", ", order.Select(status => $"{status} {counts.GetValueOrDefault(status)}"));
    }

    private static string Location(EquipmentEntry item, HomeBase home) => item.LocationKind switch
    {
        "SITE" => item.SiteName ?? "a site",
        "TECH" => $"with {item.TechName} ({(item.TechSiteKind == "SITE" ? item.TechSiteName : home.Name)})",
        "OFFSITE" => $"offsite with {item.OffsiteCustodian}",
        _ => home.Name,
    };
}
