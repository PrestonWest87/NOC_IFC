using System;
using System.Collections.Generic;
using System.Linq;

namespace NocIfc.Application.Tests;

/// <summary>
/// Synthetic, provisional calibration examples. Analyst review remains a release gate; this
/// fixture is not production evidence and does not claim the SC-002 agreement target is met.
/// </summary>
internal static class ArticleScoringReferenceCases
{
    private static readonly string[] SourceTiers = ["unknown", "low", "medium", "high", "unknown"];
    private static readonly int?[] PublishedAgeHours = [1, 24, 168, 720, null];

    private static readonly ArticleSeed[] Seeds =
    [
        new("CISA confirms an actively exploited KEV in a utility SCADA gateway", "CVE-2026-1001 affects a named gateway version used by a municipal power utility. Exploitation is active.", "ICS/OT & SCADA", "critical", false),
        new("Ransomware operators disrupt a water authority", "The campaign encrypts operational servers and interrupts water treatment operations at a named regional authority.", "Cyber: Malware & Threats", "critical", false),
        new("Zero-day exploitation reaches an electric grid operator", "A vendor advisory confirms active exploitation of a control product deployed in electric transmission infrastructure.", "Cyber: Exploits & Vulns", "critical", false),
        new("Substation sabotage causes a regional outage", "Authorities report intentional damage to a named power substation and loss of service to surrounding sites.", "Physical Security & Crime", "critical", false),
        new("Severe tornado warning threatens a regional control center", "A current warning covers the county containing an operating control center and its backup power site.", "Severe Weather & Natural Hazards", "critical", false),
        new("CISA adds a high-severity vendor vulnerability to its advisory", "The advisory identifies an affected firewall product and version but does not report active exploitation.", "Cyber: Exploits & Vulns", "high", false),
        new("Phishing campaign targets utility employees", "Researchers describe credential theft attempts against employees of several electric cooperatives.", "Cyber: Malware & Threats", "high", false),
        new("Cloud region outage interrupts a critical infrastructure provider", "A service disruption affects the hosted dispatch and telemetry services used by multiple operators.", "Cloud & IT Infrastructure", "high", false),
        new("Physical intrusion reported at a water treatment facility", "Local officials report a verified perimeter intrusion with no confirmed equipment damage.", "Physical Security & Crime", "high", false),
        new("Flash flooding closes an energy facility access road", "A current flood warning and facility notice identify a specific access route and operational delay.", "Severe Weather & Natural Hazards", "high", false),
        new("Researchers discuss an unexploited flaw in a common server product", "The report names a CVE and affected vendor but provides no evidence of exploitation or local deployment.", "Cyber: Exploits & Vulns", "watch", false),
        new("Threat researchers observe routine scanning of public addresses", "The activity is broad, low-severity, and not associated with a named campaign or affected asset.", "Cyber: Malware & Threats", "watch", false),
        new("A utility vendor publishes a maintenance advisory", "The notice describes a recommended update but no vulnerability, exploit, or service disruption.", "ICS/OT & SCADA", "watch", false),
        new("Local police investigate copper theft near a service corridor", "The report identifies theft activity near a communications route but no confirmed outage or asset damage.", "Physical Security & Crime", "watch", false),
        new("A weather watch covers a region with monitored sites", "The forecast is current but does not identify a severe warning or facility impact.", "Severe Weather & Natural Hazards", "watch", false),
        new("A retrospective summarizes a resolved 2021 security incident", "The article is historical and identifies no current exploitation, affected version, or unresolved exposure.", "Cyber: Malware & Threats", "low", false),
        new("An opinion article uses ransomware as a metaphor", "The story discusses business strategy and does not report malware, an incident, or a vulnerability.", "General", "low", true),
        new("A policy proposal discusses future infrastructure funding", "No current threat, outage, vulnerability, or operational impact is reported.", "Geopolitics & Policy", "low", true),
        new("A product launch mentions network security in passing", "The release is promotional and includes no evidence of a current cyber or physical event.", "General", "low", true),
        new("A correction retracts an earlier breach claim", "The publisher states that the reported compromise did not occur and withdraws the original claim.", "Data Breach & Privacy", "low", true),
    ];

    public static IReadOnlyList<ArticleScoringReferenceCase> Articles { get; } = BuildArticleCases();
    public static IReadOnlyList<CisComponentReferenceCase> CisComponents { get; } = BuildCisComponentCases();
    public static IReadOnlyList<CisScoreBoundaryCase> CisScoreBoundaries { get; } = BuildScoreBoundaryCases();
    public static IReadOnlyList<CisScoreCalculationCase> CisModesAndCountermeasures { get; } =
    [
        new("auto-minimum", "auto", 1, 1, 5, 5, 0, -8, "GREEN"),
        new("auto-maximum", "auto", 5, 5, 1, 1, 0, 8, "RED"),
        new("auto-middle", "auto", 3, 4, 3, 3, 0, 1, "YELLOW"),
        new("manual-low-overrides", "manual", 1, 2, 3, 3, 0, -3, "BLUE"),
        new("manual-high-overrides", "manual", 5, 5, 3, 3, 0, 4, "ORANGE"),
        new("hybrid-positive-offset", "hybrid", 3, 3, 3, 3, 3, 3, "ORANGE"),
        new("hybrid-negative-offset", "hybrid", 3, 3, 3, 3, -2, -2, "BLUE"),
        new("hybrid-upper-clamp", "hybrid", 5, 5, 1, 1, 10, 8, "RED"),
        new("hybrid-lower-clamp", "hybrid", 1, 1, 5, 5, -10, -8, "GREEN"),
    ];

    private static IReadOnlyList<ArticleScoringReferenceCase> BuildArticleCases() =>
        Seeds.SelectMany((seed, index) => SourceTiers.Select((tier, tierIndex) =>
            new ArticleScoringReferenceCase(
                $"article-{index + 1:00}-tier-{tierIndex + 1}",
                seed.Title,
                seed.Summary,
                seed.Category,
                tier,
                PublishedAgeHours[tierIndex],
                ExpectedRelevance(seed),
                ExpectedSeverity(seed),
                ExpectedEvidenceStrength(seed),
                ExpectedFreshness(PublishedAgeHours[tierIndex]),
                seed.ExpectedBand,
                seed.IsContextOnly,
                "synthetic-provisional; analyst review pending")))
            .ToArray();

    private static string ExpectedRelevance(ArticleSeed seed) => seed.IsContextOnly
        ? "none"
        : seed.ExpectedBand switch
        {
            "critical" => "critical_infrastructure",
            "high" => "infrastructure_relevant",
            "watch" => "sector_related",
            _ => "low",
        };

    private static string ExpectedSeverity(ArticleSeed seed) => seed.ExpectedBand switch
    {
        "critical" => "critical",
        "high" => "high",
        "watch" => "moderate",
        _ => "low",
    };

    private static string ExpectedEvidenceStrength(ArticleSeed seed) => seed.ExpectedBand switch
    {
        "critical" => "confirmed",
        "high" => "reported",
        "watch" => "limited",
        _ when seed.IsContextOnly => "not_evidence",
        _ => "historical",
    };

    private static string ExpectedFreshness(int? ageHours) => ageHours switch
    {
        <= 24 => "fresh",
        <= 168 => "recent",
        <= 720 => "stale",
        null => "unknown",
        _ => "old",
    };

    private static IReadOnlyList<CisComponentReferenceCase> BuildCisComponentCases() =>
    [
        new("cyber-critical-utility-kev", "global_cyber", HighCriticalGroups: 1, CurrentCves: 1, ActiveKev: true, CriticalInfrastructureTarget: true, ExpectedCriticality: 5, ExpectedLethality: 5),
        new("cyber-ics-advisory", "global_cyber", IcsAdvisory: true, CurrentCves: 1, ExpectedCriticality: 4, ExpectedLethality: 3),
        new("cyber-apt-campaign", "global_cyber", AptOrRansomware: true, ExpectedCriticality: 4, ExpectedLethality: 1),
        new("cyber-event-count-criticality", "global_cyber", HighCriticalGroups: 4, ExpectedCriticality: 3, ExpectedLethality: 1),
        new("cyber-event-count-lethality", "global_cyber", HighCriticalGroups: 6, ExpectedCriticality: 3, ExpectedLethality: 2),
        new("cyber-cve-volume-high", "global_cyber", CurrentCves: 11, ExpectedCriticality: 2, ExpectedLethality: 4),
        new("cyber-cve-volume-low", "global_cyber", CurrentCves: 1, ExpectedCriticality: 2, ExpectedLethality: 3),
        new("cyber-baseline", "global_cyber", ExpectedCriticality: 2, ExpectedLethality: 1),
        new("physical-event-count-criticality", "global_physical", HighCriticalGroups: 3, ExpectedCriticality: 5, ExpectedLethality: 1),
        new("physical-weather-count-criticality", "global_physical", ActiveWeatherWarnings: 8, ExpectedCriticality: 5, ExpectedLethality: 1),
        new("physical-single-high-group", "global_physical", HighCriticalGroups: 1, ExpectedCriticality: 4, ExpectedLethality: 1),
        new("physical-weather-count-high", "global_physical", ActiveWeatherWarnings: 4, ExpectedCriticality: 4, ExpectedLethality: 1),
        new("physical-watch-group", "global_physical", WatchGroups: 1, ExpectedCriticality: 3, ExpectedLethality: 1),
        new("physical-person-crime-critical", "global_physical", PersonCrimeCount: 5, TotalCrimeCount: 5, ExpectedCriticality: 2, ExpectedLethality: 5),
        new("physical-property-crime-critical", "global_physical", PropertyCrimeCount: 10, TotalCrimeCount: 10, ExpectedCriticality: 2, ExpectedLethality: 5),
        new("physical-person-crime-high", "global_physical", PersonCrimeCount: 3, TotalCrimeCount: 3, ExpectedCriticality: 2, ExpectedLethality: 4),
        new("physical-property-crime-moderate", "global_physical", PropertyCrimeCount: 3, TotalCrimeCount: 3, ExpectedCriticality: 2, ExpectedLethality: 3),
        new("physical-society-crime-volume", "global_physical", TotalCrimeCount: 5, ExpectedCriticality: 2, ExpectedLethality: 2),
        new("internal-assets-over-30-percent", "internal", TotalAssets: 100, MatchedAssets: 31, ExpectedCriticality: 5, ExpectedLethality: 1),
        new("internal-assets-over-20-percent", "internal", TotalAssets: 100, MatchedAssets: 21, ExpectedCriticality: 4, ExpectedLethality: 1),
        new("internal-assets-over-10-percent", "internal", TotalAssets: 100, MatchedAssets: 11, ExpectedCriticality: 3, ExpectedLethality: 1),
        new("internal-assets-over-5-percent", "internal", TotalAssets: 100, MatchedAssets: 6, ExpectedCriticality: 2, ExpectedLethality: 1),
        new("internal-assets-at-5-percent", "internal", TotalAssets: 100, MatchedAssets: 5, ExpectedCriticality: 1, ExpectedLethality: 1),
        new("internal-critical-events-over-10", "internal", CriticalAssetEventGroups: 11, TotalAssetEventGroups: 11, ExpectedCriticality: 1, ExpectedLethality: 5),
        new("internal-critical-events-over-5", "internal", CriticalAssetEventGroups: 6, TotalAssetEventGroups: 6, ExpectedCriticality: 1, ExpectedLethality: 4),
        new("internal-critical-event", "internal", CriticalAssetEventGroups: 1, TotalAssetEventGroups: 1, ExpectedCriticality: 1, ExpectedLethality: 3),
        new("internal-total-events-over-10", "internal", TotalAssetEventGroups: 11, ExpectedCriticality: 1, ExpectedLethality: 2),
        new("internal-baseline", "internal", TotalAssets: 100, ExpectedCriticality: 1, ExpectedLethality: 1),
        new("internal-empty-inventory", "internal", TotalAssets: 0, InventoryAvailable: false, ExpectedStatus: "unavailable"),
        new("global-source-partial", "global", HasPartialSource: true, ExpectedStatus: "partial"),
        new("global-source-stale", "global", HasStaleSource: true, ExpectedStatus: "partial"),
        new("global-source-missing", "global", HasMissingSource: true, ExpectedStatus: "partial"),
        new("unified-one-component-missing", "unified", HasMissingSource: true, ExpectedStatus: "partial"),
        new("unified-all-components-unavailable", "unified", HasMissingSource: true, AllRequiredSourcesUnavailable: true, ExpectedStatus: "unavailable"),
        new("global-healthy-empty", "global", ExpectedStatus: "complete"),
    ];

    private static IReadOnlyList<CisScoreBoundaryCase> BuildScoreBoundaryCases()
    {
        var cases = new List<CisScoreBoundaryCase>();
        for (var score = -8; score <= 8; score++)
        {
            var level = score switch
            {
                >= 6 => "RED",
                >= 3 => "ORANGE",
                >= -1 => "YELLOW",
                >= -4 => "BLUE",
                _ => "GREEN",
            };
            cases.Add(new CisScoreBoundaryCase(score, level));
        }
        return cases;
    }

    private sealed record ArticleSeed(
        string Title,
        string Summary,
        string Category,
        string ExpectedBand,
        bool IsContextOnly);
}

internal sealed record ArticleScoringReferenceCase(
    string Id,
    string Title,
    string Summary,
    string Category,
    string SourceQuality,
    int? PublishedAgeHours,
    string ExpectedRelevance,
    string ExpectedSeverity,
    string ExpectedEvidenceStrength,
    string ExpectedFreshness,
    string ExpectedBand,
    bool IsContextOnly,
    string ReviewStatus);

internal sealed record CisComponentReferenceCase(
    string Name,
    string Scope,
    int HighCriticalGroups = 0,
    int WatchGroups = 0,
    int CurrentCves = 0,
    bool ActiveKev = false,
    bool CriticalInfrastructureTarget = false,
    bool IcsAdvisory = false,
    bool AptOrRansomware = false,
    int ActiveWeatherWarnings = 0,
    int PersonCrimeCount = 0,
    int PropertyCrimeCount = 0,
    int TotalCrimeCount = 0,
    int TotalAssets = 0,
    int MatchedAssets = 0,
    int CriticalAssetEventGroups = 0,
    int TotalAssetEventGroups = 0,
    int ExpectedCriticality = 0,
    int ExpectedLethality = 0,
    bool InventoryAvailable = true,
    bool HasPartialSource = false,
    bool HasStaleSource = false,
    bool HasMissingSource = false,
    bool AllRequiredSourcesUnavailable = false,
    string? ExpectedStatus = null);

internal sealed record CisScoreBoundaryCase(int Score, string ExpectedLevel);

internal sealed record CisScoreCalculationCase(
    string Name,
    string Mode,
    int Criticality,
    int Lethality,
    int SystemCountermeasures,
    int NetworkCountermeasures,
    int Offset,
    int ExpectedScore,
    string ExpectedLevel);
