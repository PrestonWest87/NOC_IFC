using System.Text.Json;
using System.Text.RegularExpressions;
using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Settings;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Dashboard;
using NocIfc.Domain.Settings;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Dashboard;

public sealed record InternalRiskScoringResult(
    int? Score,
    string? RiskLevel,
    int TotalAssets,
    int TotalHardwareLoaded,
    int TotalSoftwareLoaded,
    int TotalOsintHits,
    int CriticalOsintHits,
    JsonElement HardwareData,
    JsonElement SoftwareData,
    string ScoringMode,
    int? AutoCriticality,
    int? Criticality,
    int? AutoLethality,
    int? Lethality,
    CisRiskAssessment Assessment,
    string ScoringDetailsJson);

public static class InternalRiskCisScoringPolicy
{
    public static int CalculateCriticality(int totalAssets, int matchedAssets)
    {
        if (totalAssets <= 0) throw new ArgumentOutOfRangeException(nameof(totalAssets));
        if (matchedAssets < 0 || matchedAssets > totalAssets) throw new ArgumentOutOfRangeException(nameof(matchedAssets));
        var percentage = matchedAssets / (double)totalAssets * 100;
        return percentage > 30 ? 5 : percentage > 20 ? 4 : percentage > 10 ? 3 : percentage > 5 ? 2 : 1;
    }

    public static int CalculateLethality(int criticalEventGroups, int totalEventGroups)
    {
        if (criticalEventGroups < 0 || totalEventGroups < 0 || criticalEventGroups > totalEventGroups)
            throw new ArgumentOutOfRangeException(nameof(criticalEventGroups));
        return criticalEventGroups > 10 ? 5
            : criticalEventGroups > 5 ? 4
            : criticalEventGroups > 0 ? 3
            : totalEventGroups > 10 ? 2
            : 1;
    }
}

public sealed class InternalRiskScoringCommands(
    IInternalRiskStore snapshots,
    IThreatArticleStore articles,
    ICisaKevStore cves,
    IRiskScoringSettingsStore riskSettings,
    IThreatSourceSyncStore? sourceSync = null,
    IRssSettingsStore? rssSettings = null,
    SchedulerSettingsCommands? scheduler = null)
{
    private static readonly ThreatSourceFreshnessQueries SourceFreshness = new();
    private static readonly HashSet<string> StopWords = new(
        ["and", "the", "for", "with", "system", "server", "software", "application", "platform", "tool", "device"],
        StringComparer.Ordinal);
    private static readonly HashSet<string> IgnoreNames = new(
    [
        "apps", "app store", "books", "calculator", "calendar", "canvas", "chess", "clock",
        "computer", "connect", "console", "contacts", "customer support", "dashboard", "docs",
        "facetime", "family", "file", "games", "home", "installer", "keynote", "launchpad",
        "login", "mail", "maps", "messages", "music", "network", "news", "notes", "numbers",
        "pages", "paint", "passwords", "phone", "photos", "podcasts", "preferences", "preview",
        "print", "protector", "reader", "reminders", "screenshot", "script editor", "settings",
        "siri", "slides", "software update", "stress", "system settings", "terminal", "terminals",
        "time", "tips", "utilities", "voice memos", "weather", "wish", "xbox",
    ], StringComparer.Ordinal);
    private static readonly HashSet<string> CommonNouns = new(
    [
        "apt", "npm", "yum", "pip", "brew", "mac", "windows", "linux", "android", "zoom", "cups",
        "ssh", "ftp", "telnet", "sudo", "mount", "ufw", "make", "tracker", "patch", "bash", "cron",
        "less", "office", "info", "youtube", "surface", "google",
    ], StringComparer.Ordinal);
    private static readonly HashSet<string> StrongCyberKeywords = new(
        ["vulnerability", "cve", "malware", "ransomware", "phishing", "zero-day", "0-day", "exploit", "rce", "ddos", "cyber", "hacked", "botnet"],
        StringComparer.Ordinal);
    private static readonly HashSet<string> WeakCyberKeywords = new(
        ["breach", "patch", "flaw", "leak", "bug", "actor", "bypass"], StringComparer.Ordinal);
    private static readonly Regex WordPattern = new(@"\b[a-z0-9]{2,}\b", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex CvePattern = new(@"\bCVE-\d{4}-\d{4,}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex TriggerPattern = new(@"\b[a-z]{3,}\b", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly string ProximityKeywords = string.Join("|",
        StrongCyberKeywords.Concat(["flaw", "bug", "bypass", "patch"]).Select(Regex.Escape));
    private static readonly Regex AptCollision = Collision(@"\b(?:advanced persistent threat|apt\s*(?:group|actor|campaign|hacker|attack|malware|botnet))\b");
    private static readonly Regex MacCollision = Collision(@"\b(?:mac\s*(?:address|spoofing|layer|protocol))\b");
    private static readonly Regex SurfaceCollision = Collision(@"\b(?:attack\s*surface|surface\s*area)\b");
    private static readonly Regex OfficeCollision = Collision(@"\b(?:office\s*of)\b");

    public async Task<InternalRiskScoringResult> GenerateAndSaveAsync(CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;
        var inventory = await snapshots.GetAssetInventoryAsync(cancellationToken);
        var hardware = DeduplicateHardware(inventory.HardwareAssets);
        var software = DeduplicateSoftware(inventory.SoftwareAssets);
        var recentArticles = await articles.GetRecentForInternalRiskAsync(500, now.AddDays(-30), cancellationToken);
        var recentCves = await cves.GetRecentAsync(300, DateTime.MinValue, cancellationToken);
        var settings = await riskSettings.GetAsync(cancellationToken);
        var maps = BuildAssetMaps(hardware, software);
        var byTrigger = maps.GroupBy(map => map.Trigger, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.ToArray(), StringComparer.Ordinal);

        MatchArticles(recentArticles, byTrigger);
        MatchCves(recentCves, byTrigger);
        var calculated = CalculateScore(maps, hardware.Count, software.Count, settings, now);
        var sourceStatuses = await GetSourceStatusesAsync(cancellationToken);
        if (calculated.Assessment.Status != CisRiskAssessmentStatuses.Unavailable
            && sourceStatuses.Any(source => source.Required
                && source.Status is not (ThreatSourceFreshnessStatuses.Current or ThreatSourceFreshnessStatuses.Empty)))
        {
            calculated = calculated with
            {
                Assessment = calculated.Assessment with
                {
                    Status = CisRiskAssessmentStatuses.Partial,
                    Evidence = calculated.Assessment.Evidence
                        .Concat(sourceStatuses.Where(source => source.Required).Select(source =>
                            new CisRiskEvidence("source_status", source.Key, source.Status)))
                        .Take(10)
                        .ToArray(),
                },
            };
        }
        var sourceStatusDetails = sourceStatuses.Take(20)
            .Select(source => $"{source.Key}={source.Status}")
            .ToArray();
        var details = new InternalRiskScoringDetails(calculated.Assessment, 2, sourceStatusDetails);
        var scoringDetailsJson = JsonSerializer.Serialize(details, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        if (scoringDetailsJson.Length > 16_384)
        {
            throw new InvalidOperationException("Internal risk scoring details exceed the 16 KiB storage limit.");
        }
        calculated = calculated with { ScoringDetailsJson = scoringDetailsJson };
        var snapshot = new InternalRiskSnapshotEntry(
            0,
            now,
            calculated.Score,
            calculated.RiskLevel,
            calculated.TotalAssets,
            calculated.TotalOsintHits,
            calculated.CriticalOsintHits,
            calculated.HardwareData,
            calculated.SoftwareData,
            calculated.ScoringMode,
            calculated.ScoringDetailsJson,
            calculated.Assessment);
        await snapshots.SaveSnapshotAsync(snapshot, cancellationToken);
        return calculated;
    }

    private async Task<IReadOnlyList<InternalSourceHealth>> GetSourceStatusesAsync(CancellationToken cancellationToken)
    {
        if (sourceSync is null || rssSettings is null)
        {
            return
            [
                new("rss_catalog", ThreatSourceKinds.RssFeed, ThreatSourceFreshnessStatuses.Unknown, true),
                new(ThreatSourceKeys.CisaKev, ThreatSourceKinds.CisaKev, ThreatSourceFreshnessStatuses.Unknown, true),
            ];
        }

        var catalog = await rssSettings.GetCatalogAsync(cancellationToken);
        var states = (await sourceSync.GetAllAsync(cancellationToken))
            .ToDictionary(state => state.SourceKey, StringComparer.Ordinal);
        var schedules = SchedulerSettingsCommands.Registry.ToDictionary(
            definition => definition.Key, definition => definition.DefaultSchedule, StringComparer.Ordinal);
        if (scheduler is not null)
        {
            foreach (var job in (await scheduler.GetAsync(cancellationToken)).Jobs) schedules[job.Key] = job.Schedule;
        }

        var now = DateTime.UtcNow;
        var result = new List<InternalSourceHealth>();
        var rssSchedule = schedules["rss_fetch"];
        foreach (var feed in catalog.Feeds.Where(feed => feed.IsActive != false && feed.Id > 0))
        {
            var key = ThreatSourceKeys.RssFeed(feed.Id);
            states.TryGetValue(key, out var state);
            AddSource(result, key, ThreatSourceKinds.RssFeed, state, rssSchedule, now);
        }
        AddSource(result, ThreatSourceKeys.CisaKev, ThreatSourceKinds.CisaKev,
            states.GetValueOrDefault(ThreatSourceKeys.CisaKev), schedules["cisa_kev"], now);
        return result;
    }

    private static void AddSource(
        ICollection<InternalSourceHealth> result,
        string key,
        string kind,
        ThreatSourceSyncState? state,
        SchedulerSchedule schedule,
        DateTime nowUtc)
    {
        TimeSpan? interval = schedule.ScheduleType == "interval"
            ? schedule.Unit switch
            {
                "minutes" when schedule.EveryValue is > 0 => TimeSpan.FromMinutes(schedule.EveryValue.Value),
                "hours" when schedule.EveryValue is > 0 => TimeSpan.FromHours(schedule.EveryValue.Value),
                _ => null,
            }
            : null;
        var status = SourceFreshness.Classify(state, schedule.Enabled, interval, nowUtc);
        result.Add(new InternalSourceHealth(key, kind, status, status != ThreatSourceFreshnessStatuses.Disabled));
    }

    private static IReadOnlyList<InternalRiskHardwareAsset> DeduplicateHardware(
        IReadOnlyList<InternalRiskHardwareAsset> assets) =>
        assets.Where(asset => !string.IsNullOrEmpty(asset.IpAddress))
            .GroupBy(asset => asset.IpAddress!, StringComparer.Ordinal)
            .Select(group => group.Last())
            .ToArray();

    private static IReadOnlyList<InternalRiskSoftwareAsset> DeduplicateSoftware(
        IReadOnlyList<InternalRiskSoftwareAsset> assets) =>
        assets.Where(asset => !string.IsNullOrEmpty(asset.Name))
            .GroupBy(asset => asset.Name!.Trim().ToLowerInvariant(), StringComparer.Ordinal)
            .Select(group => group.Last())
            .ToArray();

    private static IReadOnlyList<AssetSearchMap> BuildAssetMaps(
        IReadOnlyList<InternalRiskHardwareAsset> hardware,
        IReadOnlyList<InternalRiskSoftwareAsset> software)
    {
        var maps = new List<AssetSearchMap>();
        foreach (var asset in hardware)
        {
            var name = FirstTruthy(asset.OperatingSystem, asset.OsProduct).Trim().ToLowerInvariant();
            var vendor = (asset.OsVendor ?? "").Trim().ToLowerInvariant();
            var version = (asset.OsVersion ?? "").Trim().ToLowerInvariant();
            if (!IsSearchableName(name)) continue;
            var trigger = GetTriggerToken(name) ?? GetTriggerToken(vendor);
            if (trigger is null) continue;
            maps.Add(new AssetSearchMap(true, name, trigger, BuildPatterns(name, vendor, version), asset, null));
        }

        foreach (var asset in software)
        {
            var name = (asset.Name ?? "").Trim().ToLowerInvariant();
            if (!IsSearchableName(name)) continue;
            var trigger = GetTriggerToken(name);
            if (trigger is null) continue;
            maps.Add(new AssetSearchMap(false, name, trigger, BuildPatterns(name, "", ""), null, asset));
        }
        return maps;
    }

    private static bool IsSearchableName(string name) =>
        name.Length >= 2 && !IgnoreNames.Contains(name);

    private static string? GetTriggerToken(string value)
    {
        string? longest = null;
        foreach (Match match in TriggerPattern.Matches(value))
        {
            var token = match.Value;
            if (!StopWords.Contains(token) && (longest is null || token.Length > longest.Length))
            {
                longest = token;
            }
        }
        return longest;
    }

    private static IReadOnlyList<Regex> BuildPatterns(string name, string vendor, string version)
    {
        var options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline | RegexOptions.Compiled;
        var escapedName = Regex.Escape(name);
        var patterns = new List<Regex>();
        if (CommonNouns.Contains(name))
        {
            var pattern = string.IsNullOrEmpty(version)
                ? $@"(?:\b(?:{ProximityKeywords})\b.{{0,100}}\b{escapedName}\b)|(?:\b{escapedName}\b.{{0,100}}\b(?:{ProximityKeywords})\b)"
                : $@"(?:\b(?:{ProximityKeywords})\b.{{0,100}}\b{escapedName}\b.{{0,50}}\b{Regex.Escape(version)}\b)";
            patterns.Add(new Regex(pattern, options));
            return patterns;
        }

        if (!string.IsNullOrEmpty(version))
        {
            patterns.Add(new Regex($@"\b{escapedName}\b.{{0,50}}\b{Regex.Escape(version)}\b", options));
            if (!string.IsNullOrEmpty(vendor) && !name.Contains(vendor, StringComparison.Ordinal))
            {
                patterns.Add(new Regex($@"\b{Regex.Escape(vendor)}\b.{{0,50}}\b{Regex.Escape(version)}\b", options));
            }
        }
        else
        {
            patterns.Add(new Regex($@"\b{escapedName}\b", options));
        }
        return patterns;
    }

    private static void MatchArticles(
        IReadOnlyList<ThreatArticle> articles,
        IReadOnlyDictionary<string, AssetSearchMap[]> byTrigger)
    {
        foreach (var article in articles)
        {
            var status = article.ScoreAssessment?.Status ?? ArticleScoreStatuses.Legacy;
            if (status is not (ArticleScoreStatuses.Scored or ArticleScoreStatuses.Uncertain)) continue;
            var band = article.ScoreAssessment?.PriorityBand ?? ArticleScoreBands.FromScore(article.Score);
            if (band is not (ArticleScoreBands.Watch or ArticleScoreBands.High or ArticleScoreBands.Critical)) continue;
            var text = $"{article.Title ?? "None"} {article.Summary ?? ""}".ToLowerInvariant();
            var words = Tokenize(text);
            var strongHits = words.Count(StrongCyberKeywords.Contains);
            var weakHits = words.Count(WeakCyberKeywords.Contains);
            if (strongHits == 0 && weakHits < 2) continue;

            var matchCount = 0;
            var title = article.Title ?? "None";
            var eventKey = ArticleEventKey(article);
            foreach (var trigger in words)
            {
                if (!byTrigger.TryGetValue(trigger, out var assets)) continue;
                foreach (var asset in assets)
                {
                    if (matchCount >= 5) break;
                    if (CollisionFor(asset.RawName)?.IsMatch(text) == true) continue;
                    if (!asset.Patterns.Any(pattern => pattern.IsMatch(text))) continue;
                    // Version-bearing inventory only matches patterns containing that exact version.
                    asset.Matches.Add(new RiskMatch(eventKey, title, band == ArticleScoreBands.Critical, status == ArticleScoreStatuses.Uncertain));
                    matchCount++;
                }
                if (matchCount >= 5) break;
            }
        }
    }

    private static void MatchCves(
        IReadOnlyList<CisaKevEntry> cves,
        IReadOnlyDictionary<string, AssetSearchMap[]> byTrigger)
    {
        foreach (var cve in cves)
        {
            var product = cve.Product ?? "None";
            var vendor = (cve.Vendor ?? "None").ToLowerInvariant();
            var text = $"{product} {cve.Description ?? "None"}".ToLowerInvariant();
            var words = Tokenize(text);
            words.Add(vendor);
            var matchCount = 0;
            foreach (var trigger in words)
            {
                if (!byTrigger.TryGetValue(trigger, out var assets)) continue;
                foreach (var asset in assets)
                {
                    if (matchCount >= 3) break;
                    if (asset.IsHardware && asset.Hardware is { } hardware)
                    {
                        var hardwareVendor = (hardware.OsVendor ?? "").ToLowerInvariant();
                        var hardwareProduct = FirstTruthy(hardware.OperatingSystem, hardware.OsProduct).ToLowerInvariant();
                        var versionMatches = string.IsNullOrWhiteSpace(hardware.OsVersion)
                            || product.Contains(hardware.OsVersion, StringComparison.OrdinalIgnoreCase);
                        if (hardwareVendor.Length > 0 && hardwareProduct.Length > 0
                            && vendor.Contains(hardwareVendor, StringComparison.Ordinal)
                            && product.Contains(hardwareProduct, StringComparison.OrdinalIgnoreCase)
                            && versionMatches)
                        {
                            var cveKey = $"cve:{cve.CveId?.ToUpperInvariant() ?? "unknown"}";
                            asset.Matches.Add(new RiskMatch(cveKey, $"CISA KEV: {cve.CveId ?? "None"}", true, false));
                            matchCount++;
                            continue;
                        }
                    }
                    if (CollisionFor(asset.RawName)?.IsMatch(text) == true) continue;
                    if (!asset.Patterns.Any(pattern => pattern.IsMatch(text))) continue;
                    var cveEventKey = $"cve:{cve.CveId?.ToUpperInvariant() ?? "unknown"}";
                    asset.Matches.Add(new RiskMatch(cveEventKey, $"CISA KEV: {cve.CveId ?? "None"}", true, false));
                    matchCount++;
                }
                if (matchCount >= 3) break;
            }
        }
    }

    private static InternalRiskScoringResult CalculateScore(
        IReadOnlyList<AssetSearchMap> maps,
        int hardwareCount,
        int softwareCount,
        RiskScoringSettings? settings,
        DateTime asOf)
    {
        var annotatedHardware = new List<Dictionary<string, object?>>();
        var annotatedSoftware = new List<Dictionary<string, object?>>();
        foreach (var asset in maps)
        {
            var uniqueMatches = DistinctMatches(asset.Matches);
            if (uniqueMatches.Count == 0) continue;
            var riskScore = Math.Min(uniqueMatches.Count * 25, 100);
            var topThreat = uniqueMatches[0].Title;
            if (asset.IsHardware && asset.Hardware is { } hardware)
            {
                var displayName = string.IsNullOrEmpty(hardware.AssetName)
                    ? $"Device ({hardware.IpAddress})"
                    : hardware.AssetName;
                var os = $"{(string.IsNullOrEmpty(hardware.OperatingSystem) ? "Unknown" : hardware.OperatingSystem)} {hardware.OsVersion ?? ""}".Trim();
                annotatedHardware.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["Identifier"] = displayName,
                    ["IP Address"] = hardware.IpAddress,
                    ["OS"] = os,
                    ["OSINT Risk Score"] = riskScore,
                    ["OSINT Threat Matches"] = uniqueMatches.Count,
                    ["Top Threat Reference"] = topThreat,
                    ["risk_score"] = riskScore,
                    ["osint_threat_matches"] = uniqueMatches.Count,
                });
            }
            else if (asset.Software is { } software)
            {
                annotatedSoftware.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["Software Name"] = software.Name,
                    ["OSINT Risk Score"] = riskScore,
                    ["Active OSINT Matches"] = uniqueMatches.Count,
                    ["Top Threat Reference"] = topThreat,
                    ["osint_threat_matches"] = uniqueMatches.Count,
                    ["risk_level"] = riskScore >= 75 ? "HIGH" : riskScore >= 40 ? "MEDIUM" : "LOW",
                });
            }
        }

        annotatedHardware = annotatedHardware.OrderByDescending(asset => (int)asset["OSINT Risk Score"]!).ToList();
        annotatedSoftware = annotatedSoftware.OrderByDescending(asset => (int)asset["OSINT Risk Score"]!).ToList();
        var totalAssets = hardwareCount + softwareCount;
        var assetsAtRisk = annotatedHardware.Count + annotatedSoftware.Count;
        var percentAtRisk = totalAssets > 0 ? assetsAtRisk / (double)totalAssets * 100 : 0;
        var allMatches = maps.SelectMany(asset => DistinctMatches(asset.Matches))
            .GroupBy(match => match.EventKey, StringComparer.Ordinal)
            .Select(group => group.First() with
            {
                IsCritical = group.Any(match => match.IsCritical),
                IsUncertain = group.All(match => match.IsUncertain),
            })
            .ToArray();
        var criticalMatches = allMatches.Where(match => match.IsCritical).ToArray();
        var autoLethality = InternalRiskCisScoringPolicy.CalculateLethality(criticalMatches.Length, allMatches.Length);
        var autoCriticality = totalAssets > 0
            ? InternalRiskCisScoringPolicy.CalculateCriticality(totalAssets, assetsAtRisk)
            : 1;
        var scoringMode = settings?.ScoringMode switch
        {
            "manual" => "manual",
            "hybrid" => "hybrid",
            _ => "auto",
        };
        var criticality = scoringMode == "manual"
            ? Math.Clamp(settings?.InternalCriticalityOverride ?? 0, 1, 5)
            : autoCriticality;
        var lethality = scoringMode == "manual"
            ? Math.Clamp(settings?.InternalLethalityOverride ?? 0, 1, 5)
            : autoLethality;
        var systemCountermeasures = Math.Clamp(settings?.SysCountermeasures ?? 3, 1, 5);
        var networkCountermeasures = Math.Clamp(settings?.NetCountermeasures ?? 3, 1, 5);
        var offset = scoringMode == "hybrid" ? settings?.InternalRiskOffset ?? 0 : 0;
        int? score = totalAssets == 0
            ? null
            : CisRiskScoreCalculator.Calculate(criticality, lethality, systemCountermeasures, networkCountermeasures, offset);
        var riskLevel = score is { } availableScore ? CisRiskLevelMapper.FromScore(availableScore) : null;
        var assessmentStatus = totalAssets == 0
            ? CisRiskAssessmentStatuses.Unavailable
            : CisRiskAssessmentStatuses.Complete;
        var component = new CisRiskComponent(
            "internal",
            score is null ? null : criticality,
            score is null ? null : lethality,
            score is null ? null : autoCriticality,
            score is null ? null : autoLethality,
            score,
            riskLevel,
            assessmentStatus,
            totalAssets,
            allMatches.Length,
            criticalMatches.Length,
            totalAssets == 0 ? null : percentAtRisk,
            new Dictionary<string, int>(StringComparer.Ordinal)
            {
                ["total_assets"] = totalAssets,
                ["matched_assets"] = assetsAtRisk,
                ["qualifying_event_groups"] = allMatches.Length,
                ["critical_event_groups"] = criticalMatches.Length,
            });
        var assessment = new CisRiskAssessment(
            CisRiskAssessmentScopes.Internal,
            score,
            riskLevel,
            assessmentStatus,
            asOf,
            allMatches.Take(10).Select(match => new CisRiskEvidence(
                match.IsCritical ? "critical_asset_match" : "asset_match",
                match.EventKey,
                Truncate(match.IsUncertain ? $"Uncertain: {match.Title}" : match.Title, 256)))
                .ToArray(),
            [component],
            [new CisRiskAdjustment(
                "internal", scoringMode, systemCountermeasures, networkCountermeasures,
                scoringMode == "manual" ? criticality : null,
                scoringMode == "manual" ? lethality : null,
                offset)]);

        return new InternalRiskScoringResult(
            score,
            riskLevel,
            totalAssets,
            hardwareCount,
            softwareCount,
            allMatches.Length,
            criticalMatches.Length,
            JsonSerializer.SerializeToElement(annotatedHardware),
            JsonSerializer.SerializeToElement(annotatedSoftware),
            scoringMode,
            score is null ? null : autoCriticality,
            score is null ? null : criticality,
            score is null ? null : autoLethality,
            score is null ? null : lethality,
            assessment,
            "");
    }

    private static List<RiskMatch> DistinctMatches(IReadOnlyList<RiskMatch> matches)
    {
        var indices = new Dictionary<string, int>(StringComparer.Ordinal);
        var unique = new List<RiskMatch>();
        foreach (var match in matches)
        {
            if (indices.TryGetValue(match.EventKey, out var index))
            {
                var existing = unique[index];
                unique[index] = match with
                {
                    IsCritical = existing.IsCritical || match.IsCritical,
                    IsUncertain = existing.IsUncertain && match.IsUncertain,
                };
            }
            else
            {
                indices[match.EventKey] = unique.Count;
                unique.Add(match);
            }
        }
        return unique;
    }

    private static string ArticleEventKey(ThreatArticle article)
    {
        if (!string.IsNullOrWhiteSpace(article.StoryGroup)) return $"group:{article.StoryGroup}";
        var cve = CvePattern.Match($"{article.Title} {article.Summary}");
        return cve.Success ? $"cve:{cve.Value.ToUpperInvariant()}" : $"article:{article.Id}";
    }

    private static HashSet<string> Tokenize(string text) =>
        WordPattern.Matches(text).Select(match => match.Value).ToHashSet(StringComparer.Ordinal);

    private static string FirstTruthy(string? first, string? second) =>
        !string.IsNullOrEmpty(first) ? first : second ?? "";

    private static string Truncate(string value, int maximum) => value.Length <= maximum ? value : value[..maximum];

    private static Regex? CollisionFor(string rawName) => rawName switch
    {
        "apt" => AptCollision,
        "mac" => MacCollision,
        "surface" => SurfaceCollision,
        "office" => OfficeCollision,
        _ => null,
    };

    private static Regex Collision(string pattern) =>
        new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private sealed class AssetSearchMap(
        bool isHardware,
        string rawName,
        string trigger,
        IReadOnlyList<Regex> patterns,
        InternalRiskHardwareAsset? hardware,
        InternalRiskSoftwareAsset? software)
    {
        public bool IsHardware { get; } = isHardware;
        public string RawName { get; } = rawName;
        public string Trigger { get; } = trigger;
        public IReadOnlyList<Regex> Patterns { get; } = patterns;
        public InternalRiskHardwareAsset? Hardware { get; } = hardware;
        public InternalRiskSoftwareAsset? Software { get; } = software;
        public List<RiskMatch> Matches { get; } = [];
    }

    private sealed record InternalSourceHealth(string Key, string Kind, string Status, bool Required);

    private sealed record RiskMatch(string EventKey, string Title, bool IsCritical, bool IsUncertain);
}
