using System.Net;
using System.Text.RegularExpressions;

namespace NocIfc.Application.Intelligence.Preprocessing;

internal sealed record IntelExtractedEntities(
    IReadOnlyList<string> CveIds,
    IReadOnlyList<string> EntityTags);

internal static partial class IntelEntityExtractor
{
    [GeneratedRegex(
        @"\bCVE-(?<year>\d{4})-(?<number>\d{4,})\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CveRegex();

    [GeneratedRegex(
        @"(?<![\d.])(?<address>(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\d.])",
        RegexOptions.CultureInvariant)]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex(
        @"(?<![A-Z0-9_-])(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,63}(?![A-Z0-9_-])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HostnameRegex();

    [GeneratedRegex(
        @"(?<![A-F0-9])[A-F0-9]{64}(?![A-F0-9])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(
        @"\b(?:OT|ICS|SCADA|PLC|RTU|HMI|DCS|SIS|IED|BAS|Modbus(?:\s+TCP)?|DNP3|IEC[\s-]?61850|IEC[\s-]?104|OPC\s*UA|PROFINET|EtherNet/IP|BACnet|CIP|S7comm|S7-1200|S7-1500)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OtIcsRegex();

    [GeneratedRegex(
        @"\b(?:Schneider(?:\s+Electric)?|Rockwell(?:\s+Automation)?|Honeywell|Siemens|Mitsubishi(?:\s+Electric)?|Johnson\s+Controls|Emerson|ABB|Cisco|Fortinet|Palo\s+Alto(?:\s+Networks)?|Microsoft|Google|Amazon|Oracle)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OrganizationRegex();

    [GeneratedRegex(
        @"\b(?:Amazon\s+Web\s+Services|AWS|Microsoft\s+Azure|Azure|Google\s+Cloud|GCP|Microsoft\s+365|Office\s+365|Cloudflare|Oracle\s+Cloud|Salesforce)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CloudRegex();

    [GeneratedRegex(
        @"\b(?:APT|UNC|TA)\s*[- ]?\s*\d{1,4}\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ThreatGroupRegex();

    [GeneratedRegex(@"\bArkansas\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ArkansasRegex();

    [GeneratedRegex(
        @"\b(?:warning|watch|alert|storm|tornado|flood|wildfire|earthquake|heat|winter|hurricane|wind|ice|lightning|hazard|severe weather)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HazardRegex();

    [GeneratedRegex(
        @"\b(?:known[- ]exploited|exploited in the wild|CISA\s+KEV|KEV catalog)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KnownExploitedRegex();

    public static IntelExtractedEntities Extract(RawIntelItem item)
    {
        var text = string.Join(
            '\n',
            item.Title,
            item.Summary,
            item.Content,
            item.Url,
            item.Location,
            item.Region,
            string.Join('\n', item.Tags),
            string.Join('\n', item.CveIds),
            string.Join('\n', item.EntityTags));

        var cveIds = new List<string>();
        foreach (Match match in CveRegex().Matches(text))
        {
            cveIds.Add(CanonicalCve(match));
        }

        var entityTags = new List<string>();
        entityTags.AddRange(item.EntityTags);
        entityTags.AddRange(cveIds.Select(cve => $"CVE:{cve}"));

        foreach (Match match in Ipv4Regex().Matches(text))
        {
            var address = match.Groups["address"].Value;
            if (IPAddress.TryParse(address, out _))
            {
                entityTags.Add($"IP:{address}");
            }
        }

        foreach (Match match in HostnameRegex().Matches(text))
        {
            var hostname = match.Value.TrimEnd('.');
            if (!IPAddress.TryParse(hostname, out _))
            {
                entityTags.Add($"HOST:{hostname.ToLowerInvariant()}");
            }
        }

        foreach (Match match in Sha256Regex().Matches(text))
        {
            entityTags.Add($"SHA256:{match.Value.ToLowerInvariant()}");
        }

        foreach (Match match in OtIcsRegex().Matches(text))
        {
            entityTags.Add($"OT:{IntelTextAlgorithms.NormalizeWhitespace(match.Value).ToUpperInvariant()}");
        }

        foreach (Match match in OrganizationRegex().Matches(text))
        {
            entityTags.Add($"ORG:{IntelTextAlgorithms.NormalizeWhitespace(match.Value)}");
        }

        foreach (Match match in CloudRegex().Matches(text))
        {
            entityTags.Add($"CLOUD:{IntelTextAlgorithms.NormalizeWhitespace(match.Value)}");
        }

        foreach (Match match in ThreatGroupRegex().Matches(text))
        {
            entityTags.Add($"THREAT-GROUP:{IntelTextAlgorithms.NormalizeWhitespace(match.Value).ToUpperInvariant()}");
        }

        if (ArkansasRegex().IsMatch(text))
        {
            entityTags.Add("LOCATION:Arkansas");
        }

        return new IntelExtractedEntities(
            IntelTextAlgorithms.StableDistinct(cveIds, ignoreCase: true),
            IntelTextAlgorithms.StableDistinct(entityTags, ignoreCase: true));
    }

    public static bool ContainsArkansas(string? value) =>
        !string.IsNullOrWhiteSpace(value) && ArkansasRegex().IsMatch(value);

    public static bool ContainsHazardSignal(string? value) =>
        !string.IsNullOrWhiteSpace(value) && HazardRegex().IsMatch(value);

    public static bool ContainsKnownExploitedSignal(string? value) =>
        !string.IsNullOrWhiteSpace(value) && KnownExploitedRegex().IsMatch(value);

    public static bool ContainsCloudSignal(string? value) =>
        !string.IsNullOrWhiteSpace(value) && CloudRegex().IsMatch(value);

    public static bool ContainsOtIcsSignal(string? value) =>
        !string.IsNullOrWhiteSpace(value) && OtIcsRegex().IsMatch(value);

    private static string CanonicalCve(Match match) =>
        $"CVE-{match.Groups["year"].Value}-{match.Groups["number"].Value}";
}
