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
/// Resource Allocation readiness, the only place it is computed: the board shows it (<c>GET /resources/readiness</c>) and the
/// readiness brief sends its <see cref="Facts"/> to the model. Two pooled scores, each status scored by <see cref="ResourceRules"/>:
/// Deployable readiness over counted movable equipment and every tech (off duty included), and Site readiness over each
/// fiber site's status and every permanent install.
/// </summary>
public sealed record ResourceReadiness(
    ReadinessScore Deployable, ReadinessScore Site, ReadinessScore Equipment, ReadinessScore Personnel, ReadinessScore Sites,
    ReadinessScore Installed, string Facts)
{
    private static bool InstallReady(string status) => ResourceRules.InstallScores.GetValueOrDefault(status) > 0;

    public static ResourceReadiness Build(
        IReadOnlyList<EquipmentEntry> equipment, IReadOnlyList<PersonnelEntry> personnel, IReadOnlyList<ResourceSiteEntry> sites, HomeBase home,
        IReadOnlyList<EquipmentCategoryEntry> categories)
    {
        var labels = categories.ToDictionary(category => category.Key, category => category.Label, StringComparer.Ordinal);
        string Label(string key) => labels.GetValueOrDefault(key, key);
        var allMovable = equipment.Where(item => !item.IsPermanent).ToArray();
        var movable = allMovable.Where(item => ResourceRules.MovableScores.ContainsKey(item.Status)).ToArray();
        var permanent = equipment.Where(item => item.IsPermanent).ToArray();
        int Tally(string status) => allMovable.Count(item => item.Status == status);
        var equipmentScore = new ReadinessScore(movable.Sum(item => ResourceRules.MovableScores[item.Status]), movable.Length);
        var personnelScore = new ReadinessScore(personnel.Sum(tech => ResourceRules.PersonnelScores.GetValueOrDefault(tech.Status)), personnel.Count);
        var siteScore = new ReadinessScore(sites.Sum(site => ResourceRules.SiteScores.GetValueOrDefault(site.Status)), sites.Count);
        var installedScore = new ReadinessScore(permanent.Sum(item => ResourceRules.InstallScores.GetValueOrDefault(item.Status)), permanent.Length);
        var deployable = new ReadinessScore(equipmentScore.Points + personnelScore.Points, equipmentScore.Total + personnelScore.Total);
        var siteReadiness = new ReadinessScore(siteScore.Points + installedScore.Points, siteScore.Total + installedScore.Total);

        // Equipment carried by a tech counts at a monitored site only; Remote techs remain in personnel readiness, not site allocations.
        var techsAt = personnel.Where(tech => tech.SiteKind == "SITE" && tech.SiteId is not null).ToLookup(tech => tech.SiteId!.Value);
        var allItemsAt = equipment.Select(item => (item, site: ResourceRules.EquipmentSiteId(item)))
            .Where(pair => pair.site is not null).ToLookup(pair => pair.site!.Value, pair => pair.item);
        var movableItemsAt = allMovable.Select(item => (item, site: ResourceRules.EquipmentSiteId(item)))
            .Where(pair => pair.site is not null).ToLookup(pair => pair.site!.Value, pair => pair.item);

        var text = new StringBuilder();
        text.AppendLine(CultureInfo.InvariantCulture, $"Home base: {home.Name}");
        text.AppendLine(Scoring());
        text.AppendLine(CultureInfo.InvariantCulture, $"Deployable readiness (movable equipment and weighted techs): {Describe(deployable)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Site readiness (fiber sites and permanent installs): {Describe(siteReadiness)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Equipment readiness: {Describe(equipmentScore)} movable items Ready. {Counts(movable.Select(item => item.Status), [.. ResourceRules.MovableScores.Keys])}.");
        text.AppendLine(CultureInfo.InvariantCulture, $"Movable equipment not counted: {Tally("UNAVAILABLE")} UNAVAILABLE (with an outside custodian).");
        text.AppendLine(CultureInfo.InvariantCulture, $"Permanent install readiness: {Describe(installedScore)} READY for use. {Counts(permanent.Select(item => item.Status), ResourceRules.InstallStatuses)}.");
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
        text.AppendLine(CultureInfo.InvariantCulture, $"Fiber site readiness: {Describe(siteScore)}. {Counts(sites.Select(site => site.Status), ResourceRules.SiteStatuses)}.");

        text.AppendLine().AppendLine("Fiber sites that are DOWN or DEGRADED (and the resources at each):");
        var notGood = sites.Where(site => site.Status != "GOOD")
            .OrderBy(site => site.Status == "DOWN" ? 0 : 1).ThenBy(site => site.Name, StringComparer.OrdinalIgnoreCase).ToArray();
        if (notGood.Length == 0) text.AppendLine("- none");
        foreach (var site in notGood)
        {
            var here = techsAt[site.Id].Select(tech => $"tech {tech.Name} ({tech.Status})")
                .Concat(allItemsAt[site.Id].Select(item => $"{item.Name} ({item.Status})")).ToArray();
            var reasons = new List<string>();
            if (site.ManualStatus != "GOOD") reasons.Add($"set {site.ManualStatus} by {site.UpdatedBy ?? "an operator"}{(site.Note is null ? "" : $" (\"{site.Note}\")")}");
            if (site.EquipmentStatus != "GOOD") reasons.Add($"equipment {site.EquipmentStatus}");
            text.AppendLine(CultureInfo.InvariantCulture, $"- {site.Name} [{site.Status}] {string.Join("; ", reasons)}: {(here.Length == 0 ? "NO RESOURCES ASSIGNED" : string.Join(", ", here))}");
        }

        text.AppendLine().AppendLine("GOOD fiber sites that still have resources assigned:");
        var lingering = sites.Where(site => site.Status == "GOOD" && (techsAt[site.Id].Any() || movableItemsAt[site.Id].Any())).ToArray();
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

        text.AppendLine().AppendLine("Permanent installs not ready (each degrades its site):");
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
            text.AppendLine(CultureInfo.InvariantCulture, $"- {tech.Name} [{tech.Status}] at {CurrentLocation(tech.SiteKind, tech.SiteName, home)}");
        }
        return new ResourceReadiness(deployable, siteReadiness, equipmentScore, personnelScore, siteScore, installedScore, text.ToString());
    }

    /// <summary>The scoring and site rules, quoted from <see cref="ResourceRules"/> so the model never restates them from memory.</summary>
    private static string Scoring()
    {
        static string Points(IReadOnlyDictionary<string, double> scores) =>
            string.Join(", ", scores.Select(pair => string.Create(CultureInfo.InvariantCulture, $"{pair.Key}={pair.Value:0.#}")));
        var uncounted = ResourceRules.EquipmentStatuses.Where(status => !ResourceRules.MovableScores.ContainsKey(status));
        return $"Scoring rules: movable equipment {Points(ResourceRules.MovableScores)} ({string.Join(", ", uncounted)} not counted); "
            + $"techs {Points(ResourceRules.PersonnelScores)}; fiber sites {Points(ResourceRules.SiteScores)}; permanent installs {Points(ResourceRules.InstallScores)}. "
            + $"A site is DEGRADED by {string.Join(" or ", ResourceRules.DegradingMovableStatuses)} equipment or a permanent install that is "
            + $"{string.Join(", ", ResourceRules.DegradingInstallStatuses)}; an operator may also set a site DOWN or DEGRADED, and the more severe status applies.";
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
        "TECH" => $"with {item.TechName} ({CurrentLocation(item.TechSiteKind, item.TechSiteName, home)})",
        "OFFSITE" => $"offsite with {item.OffsiteCustodian}",
        _ => home.Name,
    };

    private static string CurrentLocation(string? siteKind, string? siteName, HomeBase home) => siteKind switch
    {
        "SITE" => siteName ?? "a site",
        "REMOTE" => "Remote",
        _ => home.Name,
    };
}
