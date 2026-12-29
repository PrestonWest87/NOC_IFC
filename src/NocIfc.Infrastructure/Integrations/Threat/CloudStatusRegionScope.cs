using System.Text.RegularExpressions;

namespace NocIfc.Infrastructure.Integrations.Threat;

internal static class CloudStatusRegionScope
{
    private static readonly Regex HyphenatedUsRegion = new(
        @"\bus-(?:(?:gov|iso|isob|isof)-)?[a-z]+-?\d+(?:-[a-z0-9]+)*\b",
        RegexOptions.CultureInvariant | RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex AzureUsRegion = new(
        @"\b(?:eastus2?|westus[23]?|centralus|northcentralus|southcentralus|westcentralus|usgov(?:virginia|arizona|texas|iowa)|usdod(?:east|central)|usnat(?:east|west|central))\b",
        RegexOptions.CultureInvariant | RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex NamedUsRegion = new(
        @"\b(?:u\.?s\.?[-\s]+(?:east|west|north|south|central)(?:[-\s]+(?:coast|central))?|(?:(?:north|south|east|west|central)(?:[-\s]+(?:north|south|east|west|central))?)[-\s]+u\.?s\.?(?:[-\s]+\d+)?|united\s+states(?:\s+of\s+america)?|u\.s\.a\.|usa)\b",
        RegexOptions.CultureInvariant | RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static bool HasUnitedStatesLocation(params string?[] values)
    {
        foreach (var value in values)
        {
            if (string.IsNullOrWhiteSpace(value)) continue;
            if (HyphenatedUsRegion.IsMatch(value) ||
                AzureUsRegion.IsMatch(value) ||
                NamedUsRegion.IsMatch(value))
            {
                return true;
            }
        }

        return false;
    }
}
