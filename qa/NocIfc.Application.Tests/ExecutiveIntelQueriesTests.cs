using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Domain.Dashboard;
using NocIfc.Domain.Settings;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class ExecutiveIntelQueriesTests
{
    [Fact]
    public async Task BuildsCisExecutiveIntelFromCyberPhysicalCveHazardAndCrimeInputs()
    {
        var store = new StubStore
        {
            Inputs = new ExecutiveIntelInputs(
                new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3),
                [],
                [Article(1, "Volt Typhoon ransomware targets power grid", "Critical utility attack", 85, "Cyber: Malware & Threats", "Threat Intel")],
                [Article(2, "SEL KEV exploited in the wild", "CISA advisory", 90, "ICS/OT & SCADA", "CISA Advisories")],
                [Article(3, "Arkansas substation vandalism", "Physical infrastructure", 85, "Physical Security & Crime", "Local News")],
                [new CisaKevEntry(1, "CVE-2026-1234", "Vendor", "Product", "Vulnerability", DateTime.UtcNow, "Description", "Patch", "2026-12-01")],
                [new CrimeIncidentEntry("crime-1", "Violent Proximity Threat", "Assault near facility", DateTime.UtcNow, 0.4, "High", 34.7, -92.3)],
                2,
                [new FeedSourceEntry(1, "https://example.test/rss", "Example", true)],
                FreshSourceStates()),
        };
        var report = await new ExecutiveIntelQueries(store).GetAsync(CancellationToken.None);

        Assert.Equal("ORANGE", report.CyberScore);
        Assert.Equal("YELLOW", report.PhysicalScore);
        Assert.Equal("ORANGE", report.UnifiedRisk);
        Assert.Equal(4, report.CurrentCyberPoints);
        Assert.Equal(1, report.CurrentPhysicalPoints);
        Assert.Equal(20, report.BaselineCyber);
        Assert.Equal(25, report.BaselinePhysical);
        Assert.Contains("1 current CVEs", report.CyberBrief, StringComparison.Ordinal);
        Assert.Equal(CisRiskAssessmentStatuses.Complete, report.OverallAssessment.Status);
        Assert.Contains("**CIS severity +4 (ORANGE)** on a −8 to +8 scale = Criticality ", report.CyberBrief, StringComparison.Ordinal);
        Assert.Contains("− System countermeasures 3 − Network countermeasures 3 |", report.CyberBrief, StringComparison.Ordinal);
        Assert.Contains("**CIS severity +1 (YELLOW)**", report.PhysicalBrief, StringComparison.Ordinal);
        var cyber = Assert.Single(report.RawCyberArticles);
        Assert.True(cyber.IsUtilityRelated);
        Assert.True(cyber.IsAptRelated);
        Assert.True(cyber.IsRansomware);
        Assert.Equal("Crimes Against Persons", Assert.Single(report.RecentCrimes).FbiCategory);
        Assert.Equal(4, store.CyberPoints);
        Assert.Equal(1, store.PhysicalPoints);
        Assert.Equal(0, store.RecordDateUtc.Hour);
        Assert.True(report.Timestamp.EndsWith("CST", StringComparison.Ordinal)
            || report.Timestamp.EndsWith("CDT", StringComparison.Ordinal));

        var repeated = await new ExecutiveIntelQueries(store).GetAsync(CancellationToken.None);
        Assert.Equal(report.CyberAssessment.Score, repeated.CyberAssessment.Score);
        Assert.Equal(report.CyberAssessment.Level, repeated.CyberAssessment.Level);
        Assert.Equal(report.PhysicalAssessment.Score, repeated.PhysicalAssessment.Score);
        Assert.Equal(report.OverallAssessment.Level, repeated.OverallAssessment.Level);
    }

    [Fact]
    public async Task ReportingAliasUsesNoCrimeOrWeatherInputs()
    {
        var store = new StubStore
        {
            Inputs = EmptyInputs(new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3)) with
            {
                RecentCrimes = [new CrimeIncidentEntry("crime-1", "Violent Proximity Threat", "Assault", DateTime.UtcNow, 0.5, "High", 34.7, -92.3)],
                ActiveWarningCount = 8,
            },
        };

        var report = await new ExecutiveIntelQueries(store).GetForReportingAsync(CancellationToken.None);

        Assert.Empty(report.RecentCrimes);
        Assert.Equal(-3, report.CurrentPhysicalPoints);
        Assert.Contains("0 warnings", report.PhysicalBrief, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ManualAndHybridScoringApplyOverridesAndOffsets()
    {
        var manualStore = new StubStore
        {
            Inputs = EmptyInputs(new RiskScoringSettings("manual", null, null, 1, 5, 4, 4, null, null, 0, 0, 3, 3)),
        };
        var manual = await new ExecutiveIntelQueries(manualStore).GetAsync(CancellationToken.None);
        Assert.Equal("manual", manual.ScoringMode);
        Assert.Equal(0, manual.CurrentCyberPoints);
        Assert.Equal(2, manual.AppliedOverrides.CyberCriticality.Auto);
        Assert.Equal(1, manual.AppliedOverrides.CyberCriticality.Used);
        Assert.Contains("Manual Override", manual.EvidenceLog[0], StringComparison.Ordinal);

        var hybridStore = new StubStore
        {
            Inputs = new ExecutiveIntelInputs(
                new RiskScoringSettings("hybrid", null, null, null, null, null, null, null, null, -3, 0, 3, 3),
                [],
                [Article(1, "Critical utility threat actively exploited", "power grid SCADA exploit", 85, "Cyber: Malware & Threats", "Threat Intel")],
                [Article(2, "SEL KEV incident", "exploited", 90, "ICS/OT & SCADA", "CISA Feed")],
                [], [], [], 0,
                [new FeedSourceEntry(1, "https://example.test/rss", "Example", true)],
                FreshSourceStates()),
        };
        var hybrid = await new ExecutiveIntelQueries(hybridStore).GetAsync(CancellationToken.None);
        Assert.Contains("Hybrid (offset=-3)", hybrid.EvidenceLog[0], StringComparison.Ordinal);
        Assert.Equal(1, hybrid.CurrentCyberPoints);
        Assert.Equal("YELLOW", hybrid.CyberScore);
    }

    [Fact]
    public async Task SummarizesFeedHealthAndLabelsManualModeIndicatorsAsNotApplied()
    {
        var now = DateTime.UtcNow;
        var feeds = Enumerable.Range(1, 99)
            .Select(id => new FeedSourceEntry(id, $"https://example.test/rss/{id}", $"Feed {id}", true))
            .ToArray();
        var feedStates = feeds.Select((feed, index) => index < 96
            ? new ThreatSourceSyncState(ThreatSourceKeys.RssFeed(feed.Id), ThreatSourceKinds.RssFeed,
                now, now, null, 200, 10, 5, 1)
            : new ThreatSourceSyncState(ThreatSourceKeys.RssFeed(feed.Id), ThreatSourceKinds.RssFeed,
                now, null, ThreatSourceFailureKinds.Http, 503, 10, null, null))
            .Concat(FreshSourceStates().Where(state => state.SourceKind != ThreatSourceKinds.RssFeed))
            .ToArray();
        var article = Article(1, "Active exploit targets Arkansas power grid", "CVE-2026-1234 exploited in the wild",
            85, "Cyber: Malware & Threats", "Threat Intel");
        var kev = new CisaKevEntry(1, "CVE-2026-1234", "SEL", "RTAC", "Control-system vulnerability",
            now, "Description", "Patch", null);
        var inputs = EmptyInputs(new RiskScoringSettings("manual", null, null, 1, 1, 1, 1, null, null, 0, 0, 3, 3))
            with
            {
                CyberCandidates = [article],
                RecentArticles = [article],
                FeedSources = feeds,
                SourceSyncStates = feedStates,
                ActiveKevs = [kev],
            };

        var report = await new ExecutiveIntelQueries(new StubStore { Inputs = inputs }).GetAsync(CancellationToken.None);

        Assert.Contains(report.EvidenceLog, entry => entry.Contains("96 current, 3 error", StringComparison.Ordinal));
        Assert.DoesNotContain(report.EvidenceLog, entry => entry.Contains("rss:", StringComparison.Ordinal));
        Assert.Contains(report.EvidenceLog, entry => entry.Contains("Automatic indicator (not applied in Manual mode)", StringComparison.Ordinal));
        Assert.Contains(report.EvidenceLog, entry => entry.Contains("auto L=5", StringComparison.Ordinal));
        Assert.Contains(report.EvidenceLog, entry => entry.Contains("auto C=5", StringComparison.Ordinal));
        Assert.Contains(report.CyberAssessment.Evidence, evidence => evidence.Kind == "article_group");
        Assert.Contains(report.CyberAssessment.Evidence, evidence => evidence.Kind == "source_status"
            && evidence.Reference == "RSS feeds");
    }

    [Fact]
    public async Task GlobalCyberAndPhysicalMatchEveryComponentThresholdReferenceCase()
    {
        foreach (var scenario in ArticleScoringReferenceCases.CisComponents
            .Where(item => item.Scope is CisRiskAssessmentScopes.GlobalCyber or CisRiskAssessmentScopes.GlobalPhysical))
        {
            var cyberArticles = new List<ThreatArticle>();
            var physicalArticles = new List<ThreatArticle>();
            var nextId = 1;

            void AddCyber(string title, string summary, string category = "Cyber: Malware & Threats", string source = "Threat Intel") =>
                cyberArticles.Add(Article(nextId++, title, summary, 85, category, source));

            void AddPhysical(string title, double score = 85) =>
                physicalArticles.Add(Article(nextId++, title, "Arkansas infrastructure incident", score,
                    "Physical Security & Crime", "Local News"));

            if (scenario.Scope == CisRiskAssessmentScopes.GlobalCyber)
            {
                if (scenario.CriticalInfrastructureTarget)
                    AddCyber("Utility SCADA service incident", "Power grid disruption reported");
                if (scenario.IcsAdvisory)
                    AddCyber("CISA ICS/OT advisory", "Control product advisory", "ICS/OT & SCADA", "CISA Advisories");
                if (scenario.AptOrRansomware)
                    AddCyber("APT ransomware campaign", "A campaign targets enterprise systems");
                for (var index = 0; index < scenario.HighCriticalGroups; index++)
                    AddCyber($"Cyber event {index + 1}", "Distinct threat event reported");
                if (scenario.CurrentCves > 0)
                {
                    var cves = string.Join(" ", Enumerable.Range(1, scenario.CurrentCves)
                        .Select(index => $"CVE-2026-{index:0000}"));
                    AddCyber("Current vulnerability report", cves, "Cyber: Exploits & Vulns");
                }
            }
            else
            {
                for (var index = 0; index < scenario.HighCriticalGroups; index++)
                    AddPhysical($"Arkansas substation vandalism {index + 1}");
                if (scenario.WatchGroups > 0)
                    AddPhysical("Arkansas regional security watch", 45);
            }

            var kevEntries = scenario.ActiveKev
                ? new[] { new CisaKevEntry(1, "CVE-2026-9001", "SEL", "RTAC", "Control-system vulnerability", DateTime.UtcNow, "Description", "Patch", null) }
                : [];
            var crimes = Enumerable.Range(0, scenario.PersonCrimeCount)
                .Select(index => new CrimeIncidentEntry($"person-{index}", "Violent Proximity Threat", "Assault incident", DateTime.UtcNow, 0.4, "High", 34.7, -92.3))
                .Concat(Enumerable.Range(0, scenario.PropertyCrimeCount)
                    .Select(index => new CrimeIncidentEntry($"property-{index}", "Asset/Copper Theft Risk", "Copper theft", DateTime.UtcNow, 0.4, "High", 34.7, -92.3)))
                .Concat(Enumerable.Range(0, scenario.TotalCrimeCount - scenario.PersonCrimeCount - scenario.PropertyCrimeCount)
                    .Select(index => new CrimeIncidentEntry($"society-{index}", "Public Disturbance/Narcotics", "Suspicious activity", DateTime.UtcNow, 0.4, "Low", 34.7, -92.3)))
                .ToArray();
            var articles = cyberArticles.Concat(physicalArticles).ToArray();
            var inputs = new ExecutiveIntelInputs(
                new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3),
                [], cyberArticles, articles, physicalArticles, kevEntries, crimes, scenario.ActiveWeatherWarnings,
                [new FeedSourceEntry(1, "https://example.test/rss", "Example", true)], FreshSourceStates(), kevEntries);
            var report = await new ExecutiveIntelQueries(new StubStore { Inputs = inputs }).GetAsync(CancellationToken.None);
            var assessment = scenario.Scope == CisRiskAssessmentScopes.GlobalCyber
                ? report.CyberAssessment
                : report.PhysicalAssessment;
            var component = Assert.Single(assessment.Components);

            Assert.Equal((int?)scenario.ExpectedCriticality, component.Criticality);
            Assert.Equal((int?)scenario.ExpectedLethality, component.Lethality);
        }
    }

    [Fact]
    public async Task MissingAndFailedSourcesAreNotReportedAsZeroRiskAndHealthyEmptyIsComplete()
    {
        var noStates = new StubStore
        {
            Inputs = EmptyInputs(new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3))
                with { SourceSyncStates = [] },
        };
        var unavailable = await new ExecutiveIntelQueries(noStates).GetAsync(CancellationToken.None);
        Assert.Equal(CisRiskAssessmentStatuses.Unavailable, unavailable.CyberAssessment.Status);
        Assert.Equal(CisRiskAssessmentStatuses.Unavailable, unavailable.PhysicalAssessment.Status);
        Assert.Null(unavailable.CisCyberScore);
        Assert.Null(unavailable.CurrentPhysicalPoints);
        Assert.Equal(default, noStates.RecordDateUtc);

        var current = FreshSourceStates();
        var failedCisa = current
            .Where(state => state.SourceKey != ThreatSourceKeys.CisaKev)
            .Append(new ThreatSourceSyncState(
                ThreatSourceKeys.CisaKev, ThreatSourceKinds.CisaKev, DateTime.UtcNow, null,
                ThreatSourceFailureKinds.Http, 503, 12, null, null))
            .ToArray();
        var partialStore = new StubStore
        {
            Inputs = EmptyInputs(new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3))
                with { SourceSyncStates = failedCisa },
        };
        var partial = await new ExecutiveIntelQueries(partialStore).GetAsync(CancellationToken.None);
        Assert.Equal(CisRiskAssessmentStatuses.Partial, partial.CyberAssessment.Status);
        Assert.NotNull(partial.CyberAssessment.Score);
        Assert.Equal(CisRiskAssessmentStatuses.Complete, partial.PhysicalAssessment.Status);

        var healthyEmptyStore = new StubStore
        {
            Inputs = EmptyInputs(new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3))
                with
                {
                    SourceSyncStates = FreshSourceStates()
                        .Select(state => state with { ItemsSeen = 0, ItemsAdded = 0 }).ToArray(),
                },
        };
        var healthyEmpty = await new ExecutiveIntelQueries(healthyEmptyStore).GetAsync(CancellationToken.None);
        Assert.Equal(CisRiskAssessmentStatuses.Complete, healthyEmpty.OverallAssessment.Status);
        Assert.NotNull(healthyEmpty.OverallAssessment.Level);
    }

    [Fact]
    public async Task UncertainEventsNeedCorroborationOrExactKevAndGroupedArticlesCountOnce()
    {
        var uncorroborated = UncertainArticle(1, "single.example", "Utility SCADA vulnerability report", "CVE-2026-1234");
        var singleStore = new StubStore { Inputs = InputsWithCyber([uncorroborated]) };
        var single = await new ExecutiveIntelQueries(singleStore).GetAsync(CancellationToken.None);
        Assert.Empty(single.RawCyberArticles);
        Assert.Equal(2, single.CyberAssessment.Components.Single().Criticality);

        var firstPublisher = UncertainArticle(2, "one.example", "Utility SCADA vulnerability report", "");
        var secondPublisher = UncertainArticle(3, "two.example", "Utility SCADA vulnerability report", "") with { StoryGroup = firstPublisher.StoryGroup };
        var corroborated = await new ExecutiveIntelQueries(new StubStore
        {
            Inputs = InputsWithCyber([firstPublisher, secondPublisher]),
        }).GetAsync(CancellationToken.None);
        Assert.Single(corroborated.RawCyberArticles);
        Assert.Equal(1, corroborated.CyberAssessment.Components.Single().InputCount);

        var exactMatch = UncertainArticle(4, "single.example", "Unconfirmed CVE report", "CVE-2026-1234");
        var kev = new CisaKevEntry(1, "CVE-2026-1234", "Vendor", "Product", "Advisory", DateTime.UtcNow, "", "", null);
        var exact = await new ExecutiveIntelQueries(new StubStore
        {
            Inputs = InputsWithCyber([exactMatch], [kev]),
        }).GetAsync(CancellationToken.None);
        Assert.Single(exact.RawCyberArticles);
        Assert.Equal(5, exact.CyberAssessment.Components.Single().Lethality);
    }

    private static ExecutiveIntelInputs EmptyInputs(RiskScoringSettings settings) =>
        new(settings, [], [], [], [], [], [], 0,
            [new FeedSourceEntry(1, "https://example.test/rss", "Example", true)], FreshSourceStates());

    private static IReadOnlyList<ThreatSourceSyncState> FreshSourceStates()
    {
        var now = DateTime.UtcNow;
        return
        [
            new(ThreatSourceKeys.RssFeed(1), ThreatSourceKinds.RssFeed, now, now, null, 200, 5, 1, 1),
            new(ThreatSourceKeys.CisaKev, ThreatSourceKinds.CisaKev, now, now, null, 200, 5, 1, 1),
            new(ThreatSourceKeys.Crime, ThreatSourceKinds.Crime, now, now, null, 200, 5, 1, 1),
        ];
    }

    private static ExecutiveIntelInputs InputsWithCyber(
        IReadOnlyList<ThreatArticle> articles,
        IReadOnlyList<CisaKevEntry>? kevs = null) => new(
        new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3),
        [], articles, articles, [], kevs ?? [], [], 0,
        [new FeedSourceEntry(1, "https://example.test/rss", "Example", true)], FreshSourceStates(), kevs);

    private static ThreatArticle UncertainArticle(int id, string publisher, string title, string summary) =>
        Article(id, title, summary, 85, "Cyber: Exploits & Vulns", "Threat Intel") with
        {
            StoryGroup = "uncertain-event",
            ScoreAssessment = new ArticleScoreAssessment(85, 0, null, ArticleScoreBands.Critical,
                ArticleScoreStatuses.Uncertain, ArticleScoreConfidenceLevels.Low, "medium", 2,
                DateTime.UtcNow, [], [publisher]),
        };

    private static ThreatArticle Article(
        int id,
        string title,
        string summary,
        double score,
        string category,
        string source) => new(
        id, title, $"https://example.test/{id}", summary, DateTime.UtcNow, source, score,
        category, [], false, null, null, null, false, DateTime.UtcNow, "complete", 1, null, null,
        new ArticleScoreAssessment(score, 0, null, ArticleScoreBands.FromScore(score), ArticleScoreStatuses.Scored,
            ArticleScoreConfidenceLevels.High, "medium", 2, DateTime.UtcNow, [], ["example.test"]));

    private sealed class StubStore : IExecutiveIntelStore
    {
        public ExecutiveIntelInputs Inputs { get; init; } = EmptyInputs(new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3));
        public int CyberPoints { get; private set; }
        public int PhysicalPoints { get; private set; }
        public DateTime RecordDateUtc { get; private set; }

        public Task<ExecutiveIntelInputs> GetInputsAsync(DateTime sinceUtc, DateTime nowUtc, CancellationToken cancellationToken) =>
            Task.FromResult(Inputs);

        public Task<IReadOnlyList<ThreatArticle>> GetRecentScoredArticlesAsync(
            DateTime sinceUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<ThreatArticle>>([]);

        public Task<IReadOnlyList<ThreatArticle>> GetRecentIntelArticlesAsync(
            DateTime sinceUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<ThreatArticle>>([]);

        public Task SaveDailyThreatScoreAsync(
            DateTime recordDateUtc,
            int cyberPoints,
            int physicalPoints,
            double cyberBaseline,
            double physicalBaseline,
            CancellationToken cancellationToken)
        {
            RecordDateUtc = recordDateUtc;
            CyberPoints = cyberPoints;
            PhysicalPoints = physicalPoints;
            return Task.CompletedTask;
        }
    }
}
