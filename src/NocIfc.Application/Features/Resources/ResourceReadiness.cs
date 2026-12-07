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
/// web/src/pages/resources/resources.ts: pooled over movable equipment (1 when READY), every tech including off duty
/// (1 when AVAILABLE), and fiber sites (GOOD 1, DEGRADED 0.5, DOWN 0). Permanently installed equipment is left out.
/// </summary>
public sealed record ResourceReadiness(
    ReadinessScore Overall, ReadinessScore Equipment, ReadinessScore Personnel, ReadinessScore Sites, string Facts)
{
    private static readonly Dictionary<string, double> SiteScore = new(StringComparer.Ordinal) { ["GOOD"] = 1, ["DEGRADED"] = 0.5, ["DOWN"] = 0 };

    public static ResourceReadiness Build(
        IReadOnlyList<EquipmentEntry> equipment, IReadOnlyList<PersonnelEntry> personnel, IReadOnlyList<ResourceSiteEntry> sites, HomeBase home,
        IReadOnlyList<EquipmentCategoryEntry> categories)
    {
        var labels = categories.ToDictionary(category => category.Key, category => category.Label, StringComparer.Ordinal);
        string Label(string key) => labels.GetValueOrDefault(key, key);
        var movable = equipment.Where(item => !item.IsPermanent).ToArray();
        var equipmentScore = new ReadinessScore(movable.Count(item => item.Status == "READY"), movable.Length);
        var personnelScore = new ReadinessScore(personnel.Count(tech => tech.Status == "AVAILABLE"), personnel.Count);
        var siteScore = new ReadinessScore(sites.Sum(site => SiteScore.GetValueOrDefault(site.Status)), sites.Count);
        var overall = new ReadinessScore(equipmentScore.Points + personnelScore.Points + siteScore.Points,
            equipmentScore.Total + personnelScore.Total + siteScore.Total);

        // Where each resource is now, by fiber site (a tech's equipment counts at the tech's site).
        var techsAt = personnel.Where(tech => tech.SiteKind == "SITE" && tech.SiteId is not null).ToLookup(tech => tech.SiteId!.Value);
        var itemsAt = movable.Select(item => (item, site: item.LocationKind == "SITE" ? item.SiteId : item.LocationKind == "TECH" && item.TechSiteKind == "SITE" ? item.TechSiteId : null))
            .Where(pair => pair.site is not null).ToLookup(pair => pair.site!.Value, pair => pair.item);

        var text = new StringBuilder();
        text.AppendLine(CultureInfo.InvariantCulture, $"Home base: {home.Name}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Overall readiness: {Describe(overall)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Equipment readiness: {Describe(equipmentScore)} movable items Ready. {Counts(movable.Select(item => item.Status), ["READY", "DEPLOYED", "MAINTENANCE"])}. {equipment.Count - movable.Length} permanently installed item(s) not counted.");
        // Every configured type, in admin list order, including types with no items yet; then any unlisted key.
        foreach (var key in categories.Select(category => category.Key).Concat(movable.Select(item => item.Category)).Distinct(StringComparer.Ordinal))
        {
            var items = movable.Where(item => item.Category == key).ToArray();
            var installed = equipment.Count(item => item.IsPermanent && item.Category == key);
            var note = installed == 0 ? "" : $"; {installed} permanently installed, not counted";
            text.AppendLine(items.Length == 0
                ? $"  {Label(key)}: no movable items{note}"
                : string.Create(CultureInfo.InvariantCulture, $"  {Label(key)}: {items.Count(item => item.Status == "READY")} of {items.Length} Ready ({items.Count(item => item.Status == "DEPLOYED")} deployed, {items.Count(item => item.Status == "MAINTENANCE")} in maintenance{note})"));
        }
        text.AppendLine(CultureInfo.InvariantCulture, $"Tech readiness: {Describe(personnelScore)} techs Available. {Counts(personnel.Select(tech => tech.Status), ["AVAILABLE", "EN_ROUTE", "ON_SITE", "RETURNING", "OFF_DUTY"])}.");
        text.AppendLine(CultureInfo.InvariantCulture, $"Fiber site readiness: {Describe(siteScore)}. {Counts(sites.Select(site => site.Status), ["DOWN", "DEGRADED", "GOOD"])}.");

        text.AppendLine().AppendLine("Fiber sites that are DOWN or DEGRADED (and the resources at each):");
        var notGood = sites.Where(site => site.Status != "GOOD").OrderBy(site => site.Status == "DOWN" ? 0 : 1).ThenBy(site => site.Name, StringComparer.OrdinalIgnoreCase).ToArray();
        if (notGood.Length == 0) text.AppendLine("- none");
        foreach (var site in notGood)
        {
            var here = techsAt[site.Id].Select(tech => $"tech {tech.Name} ({tech.Status})")
                .Concat(itemsAt[site.Id].Select(item => $"{item.Name} ({item.Status})")).ToArray();
            text.AppendLine(CultureInfo.InvariantCulture, $"- {site.Name} [{site.Status}]{(site.UpdatedBy is null ? "" : $" set by {site.UpdatedBy}")}: {(here.Length == 0 ? "NO RESOURCES ASSIGNED" : string.Join(", ", here))}");
        }

        text.AppendLine().AppendLine("GOOD fiber sites that still have resources assigned:");
        var lingering = sites.Where(site => site.Status == "GOOD" && (techsAt[site.Id].Any() || itemsAt[site.Id].Any())).ToArray();
        if (lingering.Length == 0) text.AppendLine("- none");
        foreach (var site in lingering)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"- {site.Name}: {string.Join(", ", techsAt[site.Id].Select(tech => $"tech {tech.Name} ({tech.Status})").Concat(itemsAt[site.Id].Select(item => $"{item.Name} ({item.Status})")))}");
        }

        text.AppendLine().AppendLine("Movable equipment that is not Ready:");
        var notReady = movable.Where(item => item.Status != "READY").ToArray();
        if (notReady.Length == 0) text.AppendLine("- none");
        foreach (var item in notReady)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"- {item.Name} ({Label(item.Category)}) [{item.Status}] at {Location(item, home)}: {item.StatusDescription}");
        }

        text.AppendLine().AppendLine("Techs:");
        if (personnel.Count == 0) text.AppendLine("- none");
        foreach (var tech in personnel)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"- {tech.Name} [{tech.Status}] at {(tech.SiteKind == "SITE" ? tech.SiteName : home.Name)}");
        }
        return new ResourceReadiness(overall, equipmentScore, personnelScore, siteScore, text.ToString());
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
