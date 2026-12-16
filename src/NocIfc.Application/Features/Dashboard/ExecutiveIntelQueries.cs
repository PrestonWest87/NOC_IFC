using NocIfc.Application.Features.Settings;
using NocIfc.Application.Abstractions.Regional;
using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Dashboard;
using NocIfc.Domain.Regional;
using NocIfc.Domain.Threat;
using System.Text.RegularExpressions;

namespace NocIfc.Application.Features.Dashboard;

public sealed class ExecutiveIntelQueries(
    IExecutiveIntelStore intel,
    IRegionalDataStore? regionalData = null,
    SchedulerSettingsCommands? scheduler = null)
{
    private static readonly string[] CyberCategories =
    ["Cyber: Exploits & Vulns", "Cyber: Malware & Threats", "ICS/OT & SCADA", "Cloud & IT Infrastructure"];
    private static readonly string[] PhysicalCategories =
    ["Physical Security & Crime", "Severe Weather & Natural Hazards", "Geopolitics & Policy"];
    private static readonly string[] GridCrimeCategories =
    [
        "Perimeter Breach/Vandalism", "Violent Proximity Threat", "Asset/Copper Theft Risk",
        "Trespassing/Suspicious Activity", "Public Disturbance/Narcotics",
    ];
    private static readonly string[] GeopoliticalNoiseWords =
        ["troop", "missile", "election", "ballot", "warfare", "kinetic", "embassy"];
    private static readonly string[] ThreatActorKeywords =
        ["volt typhoon", "sandworm", "dragos", "chernovite", "apt", "lazarus"];
    private static readonly string[] RansomwareKeywords = ["ransomware", "encryption", "extortion", "breach"];
    private static readonly string[] UtilityKeywords =
        ["grid", "power", "utility", "energy", "bes", "electric", "scada", "ics", "miso", "spp", "cooperative"];
    private static readonly string[] CriticalInfrastructureTargetKeywords =
        ["utility", "power grid", "electric grid", "grid operator", "power plant", "substation", "transmission grid", "critical infrastructure"];
    private static readonly string[] ArkansasKeywords =
        ["arkansas", "little rock", "pulaski", "benton", "entergy", "cooperative"];
    private static readonly string[] PhysicalThreatKeywords =
        ["terror", "attack", "grid", "substation", "sabotage", "vandalism", "infrastructure", "transformer", "sniper", "shoot", "explosive"];
    private static readonly string[] CriticalVendors =
        ["SEL", "SCHWEITZER", "SIEMENS", "SCHNEIDER", "GE ", "ABB", "ROCKWELL", "EMERSON", "HONEYWELL", "OMRON"];
    private static readonly string[] PersonCrimeTerms =
        ["assault", "shoot", "homicide", "murder", "violent", "robbery", "kidnap", "battery", "weapon", "gun", "stab"];
    private static readonly string[] SocietyCrimeTerms =
        ["suspicious", "disturbance", "narcotic", "drug", "loiter", "trespass"];
    private static readonly string[] PropertyCrimeTerms =
        ["vandalism", "theft", "burglary", "arson", "property", "copper", "breach", "damage", "stolen"];
    private static readonly string[] RegionalStatusFeeds =
        ["nws_region", "nws_ar", "nws_oos", "spc_day1", "spc_day2", "spc_day3", "usgs_ar", "usgs_oos"];
    private static readonly Regex CvePattern = new(@"\bCVE-\d{4}-\d{4,}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly ThreatSourceFreshnessQueries SourceFreshness = new();

    public Task<ExecutiveIntelReport> GetAsync(CancellationToken cancellationToken) =>
        GetAsync(null, null, cancellationToken);

    public Task<ExecutiveIntelReport> GetForReportingAsync(CancellationToken cancellationToken) =>
        GetAsync(0, [], cancellationToken);

    public Task<IReadOnlyList<ThreatArticle>> GetRecentScoredArticlesAsync(
        int hoursBack,
        int limit,
        CancellationToken cancellationToken)
    {
        if (hoursBack is < 1 or > 168)
        {
            throw new ArgumentOutOfRangeException(nameof(hoursBack), "hours_back must be between 1 and 168.");
        }
        if (limit is < 1 or > 300)
        {
            throw new ArgumentOutOfRangeException(nameof(limit), "limit must be between 1 and 300.");
        }
        return intel.GetRecentScoredArticlesAsync(DateTime.UtcNow.AddHours(-hoursBack), limit, cancellationToken);
    }

    private async Task<ExecutiveIntelReport> GetAsync(
        int? activeWarningCount,
        IReadOnlyList<CrimeIncidentEntry>? recentCrimes,
        CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;
        var inputs = await intel.GetInputsAsync(now.AddHours(-24), now, cancellationToken);
        if (activeWarningCount is not null || recentCrimes is not null)
        {
            inputs = inputs with
            {
                ActiveWarningCount = activeWarningCount ?? inputs.ActiveWarningCount,
                RecentCrimes = recentCrimes ?? inputs.RecentCrimes,
            };
        }
        var history = inputs.ScoreHistory;
        var averageCyber = history.Count == 0 ? 0 : history.Average(point => point.CyberPoints ?? 0);
        var averagePhysical = history.Count == 0 ? 0 : history.Average(point => point.PhysicalPoints ?? 0);
        var settings = inputs.RiskSettings;
        var baselineCyber = settings?.BaselineOverrideCyber is > 0
            ? settings.BaselineOverrideCyber.Value
            : history.Count > 0 ? Math.Max(averageCyber, 20) : 20;
        var baselinePhysical = settings?.BaselineOverridePhys is > 0
            ? settings.BaselineOverridePhys.Value
            : history.Count > 0 ? Math.Max(averagePhysical, 25) : 25;

        var sourceStatuses = await GetSourceStatusesAsync(inputs, now, cancellationToken);
        var allArticles = inputs.RecentArticles
            .Concat(inputs.CyberCandidates)
            .Concat(inputs.PhysicalCandidates)
            .GroupBy(article => article.Id)
            .Select(group => group.First())
            .ToArray();
        var kevCatalog = inputs.ActiveKevs ?? inputs.RecentCves;
        var kevIds = kevCatalog.Select(entry => entry.CveId)
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Select(id => id!.ToUpperInvariant())
            .ToHashSet(StringComparer.Ordinal);
        var pureCyber = ProcessCyberArticles(inputs.CyberCandidates, allArticles, kevIds);
        var allPhysical = ProcessPhysicalArticles(
            inputs.PhysicalCandidates.Concat(inputs.RecentArticles), allArticles, kevIds);
        var purePhysical = allPhysical
            .Where(article => ArticleBand(article) is ArticleScoreBands.High or ArticleScoreBands.Critical)
            .ToList();
        var watchPhysicalGroups = allPhysical
            .Where(article => ArticleBand(article) == ArticleScoreBands.Watch)
            .Select(EventKey)
            .Distinct(StringComparer.Ordinal)
            .Count();

        var kevCount = kevIds.Count;
        var criticalIcsCount = pureCyber.Count(article =>
            string.Equals(article.Article.Category, "ICS/OT & SCADA", StringComparison.Ordinal)
            && (Contains(article.Article.Source, "CISA") || Contains(article.Article.Source, "ICS")));
        var aptCount = pureCyber.Count(article => article.IsAptRelated);
        var ransomwareCount = pureCyber.Count(article => article.IsRansomware);
        var utilityCount = pureCyber.Count(article => article.IsUtilityRelated);
        var reportedCveIds = pureCyber
            .SelectMany(article => CvePattern.Matches($"{article.Article.Title} {article.Article.Summary}")
                .Select(match => match.Value.ToUpperInvariant()))
            .ToHashSet(StringComparer.Ordinal);
        var cveCount = kevIds.Union(reportedCveIds, StringComparer.Ordinal).Count();
        var nonKevCveCount = reportedCveIds.Except(kevIds, StringComparer.Ordinal).Count();
        var activeExploitation = pureCyber.Any(article =>
            ContainsAny($"{article.Article.Title} {article.Article.Summary}".ToLowerInvariant(),
                ["actively exploited", "active exploitation", "exploited in the wild", "exploitation in the wild"]));
        var evidence = new List<string>();

        var autoCyberLethality = 1;
        if (kevCount > 0 || activeExploitation)
        {
            autoCyberLethality = 5;
            evidence.Add($"**Active Exploitation:** {kevCount} active CISA KEVs and {reportedCveIds.Count} reported CVEs. (L=5)");
        }
        else if (nonKevCveCount > 10)
        {
            autoCyberLethality = 4;
            evidence.Add($"**High CVE Volume:** {nonKevCveCount} current non-KEV CVEs. (L=4)");
        }
        else if (nonKevCveCount > 0)
        {
            autoCyberLethality = 3;
            evidence.Add($"**Current CVE Activity:** {nonKevCveCount} current non-KEV CVEs. (L=3)");
        }
        else if (pureCyber.Count > 5)
        {
            autoCyberLethality = 2;
            evidence.Add($"**Elevated Cyber Activity:** {pureCyber.Count} threats. Potential for user-level access. (L=2)");
        }
        else
        {
            evidence.Add("**Routine Cyber Activity:** Normal probing and known low-risk activity. (L=1)");
        }

        var criticalInfrastructureGroups = pureCyber.Count(article => IsCriticalInfrastructureTarget(article.Article));
        var kevTargetsCriticalInfrastructure = kevCatalog.Any(cve =>
            ContainsAny($"{cve.Vendor} {cve.Product}".ToUpperInvariant(), CriticalVendors))
            || pureCyber.Any(article => article.IsUtilityRelated
                && CvePattern.IsMatch($"{article.Article.Title} {article.Article.Summary}"));
        var autoCyberCriticality = 2;
        if (criticalInfrastructureGroups > 0 || kevCount > 0 && kevTargetsCriticalInfrastructure)
        {
            autoCyberCriticality = 5;
            evidence.Add($"**Critical Infrastructure Target:** {criticalInfrastructureGroups} high/critical groups or targeted KEV evidence. (C=5)");
        }
        else if (criticalIcsCount > 0)
        {
            autoCyberCriticality = 4;
            evidence.Add($"**ICS/OT Advisory:** {criticalIcsCount} high/critical advisories. (C=4)");
        }
        else if (aptCount > 0 || ransomwareCount > 0)
        {
            autoCyberCriticality = 4;
            evidence.Add($"**APT/Ransomware Activity:** {aptCount} APT, {ransomwareCount} Ransomware campaigns. Critical systems targeted. (C=4)");
        }
        else if (pureCyber.Count > 3)
        {
            autoCyberCriticality = 3;
            evidence.Add($"**Elevated Threat Activity:** {pureCyber.Count} threats to less critical applications. (C=3)");
        }
        else
        {
            evidence.Add("**General Cyber Activity:** Business systems potentially affected. (C=2)");
        }

        var systemCountermeasures = Math.Clamp(settings?.SysCountermeasures ?? 3, 1, 5);
        var networkCountermeasures = Math.Clamp(settings?.NetCountermeasures ?? 3, 1, 5);
        var classifiedCrimes = inputs.RecentCrimes.Select(ClassifyCrime).ToArray();
        var personCrimes = classifiedCrimes.Count(crime => crime.FbiCategory == "Crimes Against Persons");
        var propertyCrimes = classifiedCrimes.Count(crime => crime.FbiCategory == "Crimes Against Property");
        var societyCrimes = classifiedCrimes.Count(crime => crime.FbiCategory == "Crimes Against Society");
        var totalCrimes = personCrimes + propertyCrimes + societyCrimes;

        var autoPhysicalLethality = 1;
        if (personCrimes >= 5 || propertyCrimes >= 10)
        {
            autoPhysicalLethality = 5;
        }
        else if (personCrimes >= 3 || propertyCrimes >= 6)
        {
            autoPhysicalLethality = 4;
        }
        else if (personCrimes >= 1 || propertyCrimes >= 3)
        {
            autoPhysicalLethality = 3;
        }
        else if (totalCrimes >= 5)
        {
            autoPhysicalLethality = 2;
        }

        var highCriticalPhysicalGroups = purePhysical
            .Select(EventKey)
            .Distinct(StringComparer.Ordinal)
            .Count();
        var autoPhysicalCriticality = 2;
        if (highCriticalPhysicalGroups >= 3 || inputs.ActiveWarningCount >= 8)
        {
            autoPhysicalCriticality = 5;
        }
        else if (highCriticalPhysicalGroups >= 1 || inputs.ActiveWarningCount >= 4)
        {
            autoPhysicalCriticality = 4;
        }
        else if (watchPhysicalGroups > 0)
        {
            autoPhysicalCriticality = 3;
        }

        var scoringMode = string.IsNullOrEmpty(settings?.ScoringMode) ? "auto" : settings.ScoringMode;
        var cyberCriticality = autoCyberCriticality;
        var cyberLethality = autoCyberLethality;
        var physicalCriticality = autoPhysicalCriticality;
        var physicalLethality = autoPhysicalLethality;
        var globalOffset = settings?.GlobalRiskOffset ?? 0;
        if (scoringMode == "manual")
        {
            cyberCriticality = ClampOverride(settings?.CyberCriticalityOverride);
            cyberLethality = ClampOverride(settings?.CyberLethalityOverride);
            physicalCriticality = ClampOverride(settings?.PhysicalCriticalityOverride);
            physicalLethality = ClampOverride(settings?.PhysicalLethalityOverride);
            evidence.Insert(0, $"**Scoring Mode: Manual Override** — C={cyberCriticality}, L={cyberLethality}, P_C={physicalCriticality}, P_L={physicalLethality} applied from config overrides");
        }
        else if (scoringMode == "hybrid")
        {
            var signedOffset = globalOffset >= 0 ? $"+{globalOffset}" : globalOffset.ToString();
            evidence.Insert(0, $"**Scoring Mode: Hybrid (offset={signedOffset})** — Auto-computed with {signedOffset} offset");
        }
        else
        {
            scoringMode = string.IsNullOrEmpty(scoringMode) ? "auto" : scoringMode;
            evidence.Insert(0, "**Scoring Mode: Auto** — Fully algorithmic CIS scoring");
        }

        var cyberCalculatedScore = CisRiskScoreCalculator.Calculate(
            cyberCriticality, cyberLethality, systemCountermeasures, networkCountermeasures,
            scoringMode == "hybrid" ? globalOffset : 0);
        var physicalCalculatedScore = CisRiskScoreCalculator.Calculate(
            physicalCriticality, physicalLethality, systemCountermeasures, networkCountermeasures,
            scoringMode == "hybrid" ? globalOffset : 0);
        var cyberHealth = sourceStatuses.Where(source => source.Kind is ThreatSourceKinds.RssFeed or ThreatSourceKinds.CisaKev).ToArray();
        var physicalHealth = sourceStatuses.Where(source => source.Kind is ThreatSourceKinds.RssFeed
            or ThreatSourceKinds.Crime or "regional").ToArray();
        var cyberStatus = AssessmentStatus(cyberHealth);
        var physicalStatus = AssessmentStatus(physicalHealth);
        int? cyberScore = cyberStatus == CisRiskAssessmentStatuses.Unavailable ? null : cyberCalculatedScore;
        int? physicalScore = physicalStatus == CisRiskAssessmentStatuses.Unavailable ? null : physicalCalculatedScore;
        var overallStatus = cyberStatus == CisRiskAssessmentStatuses.Unavailable
            && physicalStatus == CisRiskAssessmentStatuses.Unavailable
                ? CisRiskAssessmentStatuses.Unavailable
                : cyberStatus != CisRiskAssessmentStatuses.Complete || physicalStatus != CisRiskAssessmentStatuses.Complete
                    ? CisRiskAssessmentStatuses.Partial
                    : CisRiskAssessmentStatuses.Complete;
        int? overallScore = overallStatus == CisRiskAssessmentStatuses.Unavailable
            ? null
            : new[] { cyberScore, physicalScore }.Where(score => score is not null).Max();
        var cyberLevel = cyberScore is { } availableCyberScore ? CisRiskLevelMapper.FromScore(availableCyberScore) : null;
        var physicalLevel = physicalScore is { } availablePhysicalScore ? CisRiskLevelMapper.FromScore(availablePhysicalScore) : null;
        var overallLevel = overallScore is { } availableOverallScore ? CisRiskLevelMapper.FromScore(availableOverallScore) : null;

        var cyberComponent = new CisRiskComponent(
            "cyber", cyberScore is null ? null : cyberCriticality, cyberScore is null ? null : cyberLethality,
            cyberScore is null ? null : autoCyberCriticality, cyberScore is null ? null : autoCyberLethality,
            cyberScore, cyberLevel, cyberStatus, pureCyber.Count, pureCyber.Count, pureCyber.Count,
            InputCounts: new Dictionary<string, int>(StringComparer.Ordinal)
            {
                ["high_critical_groups"] = pureCyber.Count,
                ["active_kevs"] = kevCount,
                ["current_cves"] = cveCount,
            });
        var physicalComponent = new CisRiskComponent(
            "physical", physicalScore is null ? null : physicalCriticality, physicalScore is null ? null : physicalLethality,
            physicalScore is null ? null : autoPhysicalCriticality, physicalScore is null ? null : autoPhysicalLethality,
            physicalScore, physicalLevel, physicalStatus, highCriticalPhysicalGroups + watchPhysicalGroups,
            highCriticalPhysicalGroups + watchPhysicalGroups, highCriticalPhysicalGroups,
            InputCounts: new Dictionary<string, int>(StringComparer.Ordinal)
            {
                ["high_critical_groups"] = highCriticalPhysicalGroups,
                ["watch_groups"] = watchPhysicalGroups,
                ["active_weather_warnings"] = inputs.ActiveWarningCount,
                ["person_crimes"] = personCrimes,
                ["property_crimes"] = propertyCrimes,
                ["qualifying_crimes"] = totalCrimes,
            });
        var cyberAdjustment = new CisRiskAdjustment(
            "cyber", scoringMode, systemCountermeasures, networkCountermeasures,
            scoringMode == "manual" ? cyberCriticality : null,
            scoringMode == "manual" ? cyberLethality : null,
            scoringMode == "hybrid" ? globalOffset : 0);
        var physicalAdjustment = new CisRiskAdjustment(
            "physical", scoringMode, systemCountermeasures, networkCountermeasures,
            scoringMode == "manual" ? physicalCriticality : null,
            scoringMode == "manual" ? physicalLethality : null,
            scoringMode == "hybrid" ? globalOffset : 0);
        var cyberEvidence = AssessmentEvidence(pureCyber.Select(item => item.Article), cyberHealth)
            .Concat(kevCatalog.Take(10).Select(cve => new CisRiskEvidence(
                "kev", cve.CveId ?? "unknown", Truncate(cve.VulnerabilityName ?? cve.Product ?? "CISA KEV", 256), cve.DateAdded)))
            .Take(10).ToArray();
        var physicalEvidence = AssessmentEvidence(allPhysical, physicalHealth)
            .Concat(classifiedCrimes.Take(10).Select(crime => new CisRiskEvidence(
                "crime", crime.Incident.Id, Truncate(crime.Incident.RawTitle ?? crime.FbiCategory, 256), crime.Incident.Timestamp)))
            .Take(10).ToArray();
        var cyberAssessment = new CisRiskAssessment(
            CisRiskAssessmentScopes.GlobalCyber, cyberScore, cyberLevel, cyberStatus, now,
            cyberEvidence, [cyberComponent], [cyberAdjustment]);
        var physicalAssessment = new CisRiskAssessment(
            CisRiskAssessmentScopes.GlobalPhysical, physicalScore, physicalLevel, physicalStatus, now,
            physicalEvidence, [physicalComponent], [physicalAdjustment]);
        var overallAssessment = new CisRiskAssessment(
            CisRiskAssessmentScopes.Global, overallScore, overallLevel, overallStatus, now,
            cyberEvidence.Concat(physicalEvidence).Take(10).ToArray(), [cyberComponent, physicalComponent],
            [cyberAdjustment, physicalAdjustment]);

        evidence.AddRange(sourceStatuses.Select(source => $"**Source {source.Key}: {source.Status}**"));
        if (cyberScore is not null && physicalScore is not null)
        {
            await intel.SaveDailyThreatScoreAsync(
                now.Date, cyberScore.Value, physicalScore.Value, baselineCyber, baselinePhysical, cancellationToken);
        }

        var physicalCisLine = physicalScore is { } availablePhysicalPoints && physicalLevel is not null
            ? CisLine(availablePhysicalPoints, physicalLevel, physicalCriticality, physicalLethality,
                systemCountermeasures, networkCountermeasures, scoringMode == "hybrid" ? globalOffset : 0)
            : "CIS severity unavailable";
        var cyberCisLine = cyberScore is { } availableCyberPoints && cyberLevel is not null
            ? CisLine(availableCyberPoints, cyberLevel, cyberCriticality, cyberLethality,
                systemCountermeasures, networkCountermeasures, scoringMode == "hybrid" ? globalOffset : 0)
            : "CIS severity unavailable";

        return new ExecutiveIntelReport(
            FormatCentralTime(now),
            overallLevel,
            physicalLevel,
            FormatAssessment("Global Physical", physicalAssessment,
                $"{physicalCisLine} | {personCrimes} violent, {propertyCrimes} property, {purePhysical.Count} OSINT, {highCriticalPhysicalGroups} high/critical and {watchPhysicalGroups} watch groups; {inputs.ActiveWarningCount} warnings"),
            cyberLevel,
            FormatAssessment("Global Cyber", cyberAssessment,
                $"{cyberCisLine} | {pureCyber.Count} threats, {criticalIcsCount} high/critical ICS advisories; {kevCount} KEVs; {cveCount} current CVEs"),
            cyberScore,
            classifiedCrimes,
            pureCyber,
            allPhysical,
            evidence,
            cyberScore,
            physicalScore,
            baselineCyber,
            baselinePhysical,
            scoringMode,
            new ExecutiveRiskOverrides(
                new ExecutiveRiskOverride(autoCyberCriticality, cyberCriticality),
                new ExecutiveRiskOverride(autoCyberLethality, cyberLethality),
                new ExecutiveRiskOverride(autoPhysicalCriticality, physicalCriticality),
                new ExecutiveRiskOverride(autoPhysicalLethality, physicalLethality)),
            cyberAssessment,
            physicalAssessment,
            overallAssessment);
    }

    private static List<ExecutiveIntelArticle> ProcessCyberArticles(
        IReadOnlyList<ThreatArticle> articles,
        IReadOnlyList<ThreatArticle> allArticles,
        IReadOnlySet<string> kevIds)
    {
        return articles
            .Where(article => ArticleBand(article) is ArticleScoreBands.High or ArticleScoreBands.Critical)
            .Where(article => IsRiskEvidenceEligible(article, allArticles, kevIds))
            .Where(article =>
            {
                var text = $"{article.Title ?? ""} {article.Summary ?? ""}".ToLowerInvariant();
                return !ContainsAny(text, GeopoliticalNoiseWords)
                    || ContainsAny(text, ["infrastructure", "grid", "scada"]);
            })
            .GroupBy(EventKey, StringComparer.Ordinal)
            .Select(group => group.OrderByDescending(article => article.Score).First())
            .Select(article =>
            {
                var text = $"{article.Title ?? ""} {article.Summary ?? ""}".ToLowerInvariant();
                return new ExecutiveIntelArticle(
                    article,
                    ContainsAny(text, UtilityKeywords),
                    ContainsAny(text, ThreatActorKeywords),
                    ContainsAny(text, RansomwareKeywords));
            })
            .ToList();
    }

    private static List<ThreatArticle> ProcessPhysicalArticles(
        IEnumerable<ThreatArticle> articles,
        IReadOnlyList<ThreatArticle> allArticles,
        IReadOnlySet<string> kevIds)
    {
        return articles
            .Where(article => ArticleBand(article) is ArticleScoreBands.Watch or ArticleScoreBands.High or ArticleScoreBands.Critical)
            .Where(article => IsRiskEvidenceEligible(article, allArticles, kevIds))
            .Where(article =>
            {
                var text = $"{article.Title ?? ""} {article.Summary ?? ""}".ToLowerInvariant();
                var source = (article.Source ?? "").ToLowerInvariant();
                return !source.Contains("cisa", StringComparison.Ordinal)
                    && !source.Contains("ics-cert", StringComparison.Ordinal)
                    && !text.Contains("cyber", StringComparison.Ordinal)
                    && !text.Contains("cve-", StringComparison.Ordinal)
                    && ContainsAny(text, ArkansasKeywords)
                    && ContainsAny(text, PhysicalThreatKeywords);
            })
            .GroupBy(EventKey, StringComparer.Ordinal)
            .Select(group => group.OrderByDescending(article => article.Score).First())
            .ToList();
    }

    private static bool IsRiskEvidenceEligible(
        ThreatArticle article,
        IReadOnlyList<ThreatArticle> allArticles,
        IReadOnlySet<string> kevIds)
    {
        var status = article.ScoreAssessment?.Status ?? ArticleScoreStatuses.Legacy;
        if (status == ArticleScoreStatuses.Scored) return true;
        if (status != ArticleScoreStatuses.Uncertain) return false;

        var articleCves = CvePattern.Matches($"{article.Title} {article.Summary}")
            .Select(match => match.Value.ToUpperInvariant());
        if (articleCves.Any(kevIds.Contains)) return true;

        var groupKey = EventKey(article);
        var publishers = allArticles
            .Where(member => EventKey(member) == groupKey)
            .SelectMany(PublisherHosts)
            .Distinct(StringComparer.Ordinal)
            .Take(2)
            .Count();
        return publishers > 1;
    }

    private static IReadOnlyList<string> PublisherHosts(ThreatArticle article)
    {
        if (article.ScoreAssessment?.PublisherHosts is { Count: > 0 } snapshot)
        {
            return snapshot;
        }
        if (Uri.TryCreate(article.Link, UriKind.Absolute, out var link)
            && (link.Scheme is "http" or "https") && !string.IsNullOrWhiteSpace(link.Host))
        {
            var host = link.IdnHost.ToLowerInvariant();
            return [host.StartsWith("www.", StringComparison.Ordinal) ? host[4..] : host];
        }
        return [];
    }

    private static string EventKey(ThreatArticle article)
    {
        if (!string.IsNullOrWhiteSpace(article.StoryGroup)) return $"group:{article.StoryGroup}";
        var cve = CvePattern.Match($"{article.Title} {article.Summary}");
        return cve.Success ? $"cve:{cve.Value.ToUpperInvariant()}" : $"article:{article.Id}";
    }

    private static bool IsCriticalInfrastructureTarget(ThreatArticle article) =>
        ContainsAny($"{article.Title ?? ""} {article.Summary ?? ""}".ToLowerInvariant(), CriticalInfrastructureTargetKeywords);

    private static string? ArticleBand(ThreatArticle article) =>
        article.ScoreAssessment?.Status is ArticleScoreStatuses.Scored or ArticleScoreStatuses.Uncertain
            ? article.ScoreAssessment.PriorityBand ?? ArticleScoreBands.FromScore(article.Score)
            : null;

    private async Task<IReadOnlyList<SourceHealth>> GetSourceStatusesAsync(
        ExecutiveIntelInputs inputs,
        DateTime nowUtc,
        CancellationToken cancellationToken)
    {
        var schedules = SchedulerSettingsCommands.Registry.ToDictionary(
            definition => definition.Key,
            definition => definition.DefaultSchedule,
            StringComparer.Ordinal);
        if (scheduler is not null)
        {
            foreach (var job in (await scheduler.GetAsync(cancellationToken)).Jobs)
            {
                schedules[job.Key] = job.Schedule;
            }
        }

        var states = (inputs.SourceSyncStates ?? []).ToDictionary(state => state.SourceKey, StringComparer.Ordinal);
        var result = new List<SourceHealth>();
        var rssSchedule = schedules["rss_fetch"];
        if (inputs.FeedSources is null)
        {
            AddStoredSource(result, "rss_catalog", ThreatSourceKinds.RssFeed, null, rssSchedule, nowUtc);
        }
        else
        {
            foreach (var feed in inputs.FeedSources.Where(feed => feed.IsActive != false && feed.Id > 0))
            {
                states.TryGetValue(ThreatSourceKeys.RssFeed(feed.Id), out var state);
                AddStoredSource(result, ThreatSourceKeys.RssFeed(feed.Id), ThreatSourceKinds.RssFeed, state, rssSchedule, nowUtc);
            }
        }

        AddStoredSource(result, ThreatSourceKeys.CisaKev, ThreatSourceKinds.CisaKev,
            states.GetValueOrDefault(ThreatSourceKeys.CisaKev), schedules["cisa_kev"], nowUtc);
        AddStoredSource(result, ThreatSourceKeys.Crime, ThreatSourceKinds.Crime,
            states.GetValueOrDefault(ThreatSourceKeys.Crime), schedules["crime_fetch"], nowUtc);

        if (regionalData is not null)
        {
            var regionalStatuses = await regionalData.GetGeoJsonFeedStatusesAsync(RegionalStatusFeeds, cancellationToken);
            foreach (var feedName in RegionalStatusFeeds)
            {
                regionalStatuses.TryGetValue(feedName, out var feed);
                var (status, hasLastGood) = RegionalStatus(feedName, feed, nowUtc);
                result.Add(new SourceHealth(feedName, "regional", status, true, hasLastGood));
            }
        }
        return result;
    }

    private static void AddStoredSource(
        ICollection<SourceHealth> result,
        string key,
        string kind,
        ThreatSourceSyncState? state,
        SchedulerSchedule schedule,
        DateTime nowUtc)
    {
        var status = SourceFreshness.Classify(state, schedule.Enabled, ScheduleInterval(schedule), nowUtc);
        var required = status != ThreatSourceFreshnessStatuses.Disabled;
        var hasLastGood = status is ThreatSourceFreshnessStatuses.Current
            or ThreatSourceFreshnessStatuses.Empty
            or ThreatSourceFreshnessStatuses.Degraded
            or ThreatSourceFreshnessStatuses.Stale;
        result.Add(new SourceHealth(key, kind, status, required, hasLastGood));
    }

    private static TimeSpan? ScheduleInterval(SchedulerSchedule schedule) => schedule.ScheduleType != "interval"
        ? null
        : schedule.Unit switch
        {
            "minutes" when schedule.EveryValue is > 0 => TimeSpan.FromMinutes(schedule.EveryValue.Value),
            "hours" when schedule.EveryValue is > 0 => TimeSpan.FromHours(schedule.EveryValue.Value),
            _ => null,
        };

    private static (string Status, bool HasLastGood) RegionalStatus(
        string feedName,
        GeoJsonFeedStatus? feed,
        DateTime nowUtc)
    {
        var lastSuccess = feed?.LastSuccessAt ?? feed?.UpdatedAt;
        if (!string.IsNullOrEmpty(feed?.LastError))
        {
            return lastSuccess is null
                ? (ThreatSourceFreshnessStatuses.Error, false)
                : (ThreatSourceFreshnessStatuses.Stale, true);
        }
        if (lastSuccess is null)
        {
            return feed?.LastAttemptAt is null
                ? (ThreatSourceFreshnessStatuses.Unknown, false)
                : (ThreatSourceFreshnessStatuses.Error, false);
        }

        var staleAfter = feedName.StartsWith("nws_", StringComparison.Ordinal)
            ? TimeSpan.FromSeconds(180)
            : TimeSpan.FromMinutes(15);
        if (nowUtc - lastSuccess.Value > staleAfter)
        {
            return (ThreatSourceFreshnessStatuses.Stale, true);
        }
        return feed?.FeatureCount == 0
            ? (ThreatSourceFreshnessStatuses.Empty, true)
            : (ThreatSourceFreshnessStatuses.Current, true);
    }

    private static string AssessmentStatus(IReadOnlyList<SourceHealth> sources)
    {
        var required = sources.Where(source => source.Required).ToArray();
        if (required.Length == 0 || !required.Any(source => source.HasLastGood))
        {
            return CisRiskAssessmentStatuses.Unavailable;
        }
        return required.All(source => source.Status is ThreatSourceFreshnessStatuses.Current or ThreatSourceFreshnessStatuses.Empty)
            ? CisRiskAssessmentStatuses.Complete
            : CisRiskAssessmentStatuses.Partial;
    }

    private static IReadOnlyList<CisRiskEvidence> AssessmentEvidence(
        IEnumerable<ThreatArticle> articles,
        IEnumerable<SourceHealth> sources) =>
        sources.Select(source => new CisRiskEvidence(
                "source_status", source.Key, source.Status))
            .Concat(articles.Take(10).Select(article => new CisRiskEvidence(
                "article_group", EventKey(article), Truncate(article.Title ?? "Untitled article", 256), article.PublishedDate)))
            .Take(10)
            .ToArray();

    private static string FormatAssessment(string label, CisRiskAssessment assessment, string details) =>
        assessment.Score is { } score && assessment.Level is { } level
            ? $"{label}: CIS score {score} | {level} | status={assessment.Status}; {details}"
            : $"{label}: CIS unavailable | status={assessment.Status}; {details}";

    private static string Truncate(string value, int maximum) => value.Length <= maximum ? value : value[..maximum];

    private static ExecutiveIntelCrime ClassifyCrime(CrimeIncidentEntry incident)
    {
        var text = $"{incident.RawTitle ?? ""} {incident.Category ?? ""}".ToLowerInvariant();
        var category = ContainsAny(text, PersonCrimeTerms)
            ? "Crimes Against Persons"
            : ContainsAny(text, SocietyCrimeTerms)
                ? "Crimes Against Society"
                : ContainsAny(text, PropertyCrimeTerms)
                    ? "Crimes Against Property"
                    : "Crimes Against Society";
        return new ExecutiveIntelCrime(incident, category);
    }

    private static bool ContainsAny(string value, IEnumerable<string> terms) =>
        terms.Any(term => value.Contains(term, StringComparison.Ordinal));

    private static bool Contains(string? value, string term) =>
        (value ?? "").Contains(term, StringComparison.OrdinalIgnoreCase);

    private static int ClampOverride(int? value) => Math.Clamp(value ?? 0, 1, 5);

    /// <summary>The CIS severity spelled out: signed score, level, and the terms that produce it.</summary>
    internal static string CisLine(int score, string level, int criticality, int lethality, int system, int network, int offset)
    {
        var offsetText = offset == 0 ? "" : $" {(offset > 0 ? "+" : "−")} offset {Math.Abs(offset)}";
        return $"**CIS severity {Signed(score)} ({level})** on a −8 to +8 scale = Criticality {criticality} + Lethality {lethality} − System countermeasures {system} − Network countermeasures {network}{offsetText}";
    }

    private static string Signed(int value) => value > 0 ? $"+{value}" : value < 0 ? $"−{-value}" : "0";

    private static string FormatCentralTime(DateTime utc)
    {
        var zone = SchedulerScheduleClock.CentralTimeZone;
        var local = TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), zone);
        return $"{local:HH:mm:ss} {(zone.IsDaylightSavingTime(local) ? "CDT" : "CST")}";
    }

    private sealed record SourceHealth(string Key, string Kind, string Status, bool Required, bool HasLastGood);
}
