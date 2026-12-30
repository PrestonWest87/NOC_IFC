using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Application.Features.Settings;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Dashboard;
using NocIfc.Domain.Settings;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class GlobalBriefGenerationCommandsTests
{
    [Fact]
    public async Task MapsEvidenceAndSavesNarrativeGlobalBriefWithoutCisDiagnostics()
    {
        var usArticle = Article(1, "APT29 targets Texas power grid", "Attack activity observed.", "Cyber: Malware & Threats");
        var internationalArticle = Article(2, "Ransomware attacks European hospitals", "Healthcare disruption reported.", "Cyber: Malware & Threats");
        var executive = new StubExecutiveIntelStore(Inputs(usArticle), [usArticle, internationalArticle]);
        var oldArkansasHazard = Hazard("Tornado Warning", "Pulaski County", updatedAt: DateTime.UtcNow.AddDays(-2));
        var borderHazard = Hazard("Severe Thunderstorm Warning", "McCurtain County, Oklahoma", "border");
        var outsideHazard = Hazard("Hurricane Warning", "Miami-Dade County, Florida", "outside");
        var dashboard = new StubDashboardStore { Hazards = [oldArkansasHazard, borderHazard, outsideHazard] };
        var settings = new StubSettingsStore(ActiveSettings());
        var kev = new StubKevStore();
        var crimeTime = DateTime.UtcNow.AddHours(-3);
        var crime = new CrimeIncidentEntry(
            "crime-1", "Burglary", "Burglary reported near Little Rock", crimeTime, 6.4, "Moderate", null, null);
        var outageTime = DateTime.UtcNow.AddHours(-2);
        var outage = new CloudOutageEntry(
            1, "Example Cloud", "Storage", "Elevated error rate", "One region reported errors.",
            "https://status.example.test/incidents/1", null, outageTime, "incident-1", "investigating");
        var crimeStore = new StubThreatStatusStore([crime], [outage]);
        var llm = new StubLlm(
            new LlmChatCompletionResult(
                true,
                "- APT29 targets Texas power grid using malware CVE-2026-1234\n- Ransomware attacks European hospitals",
                null,
                Usage: new LlmTokenUsage(100, 20, 120, null, 8)),
            new LlmChatCompletionResult(
                true,
                "Tornado Warning, Severe Thunderstorm Warning, and burglary record preserved from supplied inputs.",
                null,
                Usage: new LlmTokenUsage(80, 15, 95, 2, null)),
            new LlmChatCompletionResult(true, ReportFixture(
                executiveSummary: "Supplied reporting describes APT29 activity against U.S. power infrastructure in Texas and ransomware reporting about European hospitals. The source material names CVE-2026-1234. Regional records include tornado and severe-thunderstorm alerts, and the crime query returned a burglary record.",
                cyberThreats: "Reporting identifies APT29 activity against the Texas Electric/Power Grid and a reference to CVE-2026-1234. A separate item reports ransomware affecting European hospitals.",
                electricPower: "The Texas power-grid item explicitly names electric-power infrastructure and APT29.",
                physicalSecurity: "The supplied crime record has source category Burglary, stored distance 6.4 miles, and source severity Moderate.",
                regionalWeather: "The supplied records include a Tornado Warning for Pulaski County and a Severe Thunderstorm Warning for McCurtain County, Oklahoma."),
                null,
                FinishReason: "stop",
                Usage: new LlmTokenUsage(300, 75, 375, null, 10)));
        var command = CreateCommand(
            executive,
            dashboard,
            settings,
            llm,
            kev,
            crimeStore);
        var progress = new List<BriefGenerationProgress>();

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(result.Brief, dashboard.SavedGlobalBrief);
        Assert.StartsWith("# Global Threat Brief", result.Brief);
        Assert.Contains("## Geopolitical Developments", result.Brief);
        Assert.Contains("## Information Technology & Cloud Services", result.Brief);
        Assert.Contains("## Operational Technology (OT), ICS & SCADA", result.Brief);
        Assert.Contains("## Oil & Gas", result.Brief);
        Assert.Contains("## Electric Power", result.Brief);
        Assert.Contains("## Physical Security & Crime", result.Brief);
        Assert.Contains("## Regional Weather & Hazards", result.Brief);
        Assert.Contains("Electric/Power Grid", result.Brief);
        Assert.Contains("APT29", result.Brief);
        Assert.Contains("CVE-2026-1234", result.Brief);
        Assert.Contains("Tornado Warning", result.Brief);
        Assert.Contains("Burglary", result.Brief);
        Assert.Contains("6.4 miles", result.Brief);
        Assert.Contains("Geopolitical", llm.Calls[0].Messages[0].Content, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("U.S. power infrastructure", result.Brief);
        Assert.Contains("not use prior model knowledge", llm.Calls[^1].Messages[0].Content, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Do not generate recommendations", llm.Calls[^1].Messages[0].Content, StringComparison.Ordinal);
        Assert.Contains("not an internal asset assessment", llm.Calls[^1].Messages[0].Content, StringComparison.OrdinalIgnoreCase);
        PlainLanguagePromptAssertions.AssertApplied(llm.Calls[^1].Messages[0].Content);
        PlainLanguagePromptAssertions.AssertNotApplied(llm.Calls[0].Messages[0].Content);
        Assert.Contains("Do not infer a crime type", llm.Calls[1].Messages[0].Content, StringComparison.Ordinal);
        Assert.Contains("McCurtain County, Oklahoma", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("Pulaski County", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("Description: Storm details", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains($"Record updated: {oldArkansasHazard.UpdatedAt!.Value:O}", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains($"Last seen: {oldArkansasHazard.LastSeenAt!.Value:O}", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains($"Sent: {oldArkansasHazard.SentAt!.Value:O}", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains($"Expires: {oldArkansasHazard.ExpiresAt!.Value:O}", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("Message type: Alert", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("Burglary reported near Little Rock", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains(crimeTime.ToString("O"), llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("Source severity: Moderate", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("distance_miles: 6.4", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.DoesNotContain("Hurricane Warning", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("CISA required action: Patch", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("Description: Test KEV description", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.DoesNotContain("WATCH", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("Stored resolution state: not stated", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("Source status code: investigating", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("One region reported errors.", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains(outageTime.ToString("O"), llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.Equal(10.0, crimeStore.MaxDistance);
        Assert.InRange(crimeStore.OccurredAfterUtc!.Value, DateTime.UtcNow.AddHours(-24).AddMinutes(-1), DateTime.UtcNow.AddHours(-24).AddMinutes(1));
        Assert.DoesNotContain("Global CIS Assessment", result.Brief);
        Assert.DoesNotContain("Applied scoring settings", result.Brief);
        Assert.DoesNotContain("Source status and evidence", result.Brief);
        Assert.DoesNotContain("C=5 L=1", result.Brief);
        Assert.DoesNotContain("THREAT LEVEL:", result.Brief, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(3, llm.Calls.Count);
        Assert.NotNull(kev.AddedAfterUtc);
        Assert.Equal(DateTime.MinValue, kev.AddedAfterUtc);
        Assert.Equal("complete", progress[^1].Stage);
        Assert.Equal(100, progress[^1].Percent);
        Assert.Equal(
            new BriefGenerationLlmUsage(
                "openai_compatible",
                "test-model",
                false,
                3,
                480,
                110,
                590,
                2,
                18,
                "stop"),
            progress[^1].LlmUsage);
    }

    [Fact]
    public async Task IncludesOnlyTheFiftyNewestCrimeRecordsInThePhysicalEvidence()
    {
        var now = DateTime.UtcNow;
        var crimes = Enumerable.Range(0, 60)
            .Select(index => new CrimeIncidentEntry(
                $"crime-{index}", "Theft", $"Incident {index}", now.AddMinutes(-index), index / 10.0, "Moderate", null, null))
            .ToArray();
        var dashboard = new StubDashboardStore();
        var threatStatus = new StubThreatStatusStore(crimes);
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "Physical crime records mapped.", null),
            new LlmChatCompletionResult(true, ReportFixture(
                physicalSecurity: "The supplied crime records are summarized here."), null));
        var command = CreateCommand(
            new StubExecutiveIntelStore(EmptyInputs(), []), dashboard,
            new StubSettingsStore(ActiveSettings()), llm, new StubKevStore([]), threatStatus);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);
        var physicalMapCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Extract each supplied physical record", StringComparison.Ordinal))
            .ToArray();
        var physicalMapInput = string.Join('\n', physicalMapCalls.Select(call => call.Messages[1].Content));

        Assert.True(result.Success);
        Assert.Single(physicalMapCalls);
        Assert.Equal(50, physicalMapInput.Split("CRIME RECORD", StringSplitOptions.None).Length - 1);
        Assert.Contains("Incident 0", physicalMapInput);
        Assert.Contains("Incident 49", physicalMapInput);
        Assert.DoesNotContain("Incident 50", physicalMapInput);
        Assert.DoesNotContain("Incident 59", physicalMapInput);
        Assert.Contains("crime query matched 60 records", llm.Calls[^1].Messages[1].Content, StringComparison.Ordinal);
        Assert.Equal(2, llm.Calls.Count);
    }

    [Fact]
    public async Task IncludesRecentFullContentWithoutPassingAppScoreLabelsToTheBrief()
    {
        var articles = Enumerable.Range(1, 25)
            .Select(index => Article(index, $"APT29 targets Texas power grid event {index}",
                "Distinct threat activity reported.", "Cyber: Malware & Threats", 45))
            .ToArray();
        articles[0] = articles[0] with { FullContent = new string('x', 250) + " Full article body sentinel." };
        var mappedEvidence = string.Join('\n', Enumerable.Range(1, 25)
            .Select(index => $"- APT29 targets Texas power grid event {index} using distinct technique {index}."));
        var dashboard = new StubDashboardStore();
        var executive = new StubExecutiveIntelStore(Inputs(articles[0]), articles);
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, mappedEvidence, null),
            new LlmChatCompletionResult(true, ReportFixture(
                executiveSummary: "Multiple supplied items describe APT29 activity involving a Texas power-grid target. The reporting is external and does not establish IFC asset exposure.",
                cyberThreats: "The supplied items describe repeated APT29 activity against a Texas power-grid target across distinct reports.",
                electricPower: "The source items explicitly name power-grid infrastructure."), null));
        var command = CreateCommand(executive, dashboard, new StubSettingsStore(ActiveSettings(contextWindow: 64_000)), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        Assert.Contains("Full article body sentinel", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.DoesNotContain("watch", llm.Calls[0].Messages[1].Content, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Article #1", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("Title: APT29 targets Texas power grid event 25", llm.Calls[0].Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("event 25", llm.Calls[1].Messages[1].Content, StringComparison.Ordinal);
        Assert.DoesNotContain("event 25", result.Brief, StringComparison.Ordinal);
        Assert.DoesNotContain("Global CIS Assessment", result.Brief, StringComparison.Ordinal);
        Assert.Equal(2, llm.Calls.Count);
    }

    [Fact]
    public async Task CompactsLongArticleContentToRelevantExtractiveEvidenceBeforeMapping()
    {
        var article = Article(
            1,
            "Vendor advisory names CVE-2026-7777 for grid control appliances",
            "Short stored summary.",
            "Cyber: Vulnerability");
        var unrelatedText = string.Join(' ',
            Enumerable.Repeat("Routine release notes describe generic product background.", 18));
        article = article with
        {
            FullContent = $"Routine vendor introduction. {unrelatedText} "
                + "CVE-2026-7777 is actively exploited against grid control appliances. "
                + "CISA recommends applying the vendor patch before 2026-12-30. "
                + new string('z', 900),
        };
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "Mapped source evidence.", null),
            new LlmChatCompletionResult(true, ReportFixture(
                executiveSummary: "The supplied advisory describes active exploitation of CVE-2026-7777 and gives a patch date."), null));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]),
            new StubDashboardStore(),
            new StubSettingsStore(ActiveSettings()),
            llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);
        var mapCall = Assert.Single(llm.Calls, call =>
            call.Messages[0].Content.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal));
        var mappedInput = mapCall.Messages[1].Content;

        Assert.True(result.Success);
        Assert.Contains("CVE-2026-7777 is actively exploited against grid control appliances.", mappedInput);
        Assert.Contains("CISA recommends applying the vendor patch before 2026-12-30.", mappedInput);
        Assert.Contains("[source excerpt]", mappedInput);
        Assert.DoesNotContain("Routine release notes describe generic product background.", mappedInput);
        Assert.DoesNotContain(new string('z', 100), mappedInput);
    }

    [Fact]
    public async Task DisablesQwenThinkingOnlyForGlobalEvidenceMappingAndReductionByDefault()
    {
        var articles = Enumerable.Range(1, 65)
            .Select(index => Article(index, $"APT29 power-grid event {index}", "Source reporting.", "Cyber: Threats"))
            .ToArray();
        var llm = new StubLlm((_, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Mapped evidence.", null);
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Reduced evidence.", null);
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            new StubDashboardStore(),
            new StubSettingsStore(ActiveSettings(
                provider: "vllm",
                modelName: "Qwen3.8-27B")),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        var evidenceCallIndices = llm.Calls
            .Select((call, index) => (call, index))
            .Where(item => item.call.Messages[0].Content.Contains("Analyze all input items", StringComparison.Ordinal)
                || item.call.Messages[0].Content.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
            .Select(item => item.index)
            .ToArray();
        Assert.NotEmpty(evidenceCallIndices);
        Assert.All(evidenceCallIndices, index =>
            Assert.Equal(false, llm.RequestSettings[index].EnableThinking));
        var finalReportIndex = llm.Calls.FindIndex(call =>
            call.Messages[0].Content.Contains("You are preparing the Global Threat Brief", StringComparison.Ordinal));
        Assert.True(finalReportIndex >= 0);
        Assert.Null(llm.RequestSettings[finalReportIndex].EnableThinking);
    }

    [Fact]
    public async Task CanRunEveryGlobalBriefCompletionWithoutTheResponseCache()
    {
        var article = Article(17, "APT29 targets utility networks", "Source reporting.", "Cyber: Threats");
        var llm = new StubLlm((_, messages, _) =>
            messages[0].Content.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal)
                ? new LlmChatCompletionResult(true, "Mapped source evidence.", null)
                : new LlmChatCompletionResult(true, ReportFixture(), null));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]),
            new StubDashboardStore(),
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(
            _ => { }, CancellationToken.None, bypassResponseCache: true);

        Assert.True(result.Success);
        Assert.Equal(2, llm.Calls.Count);
        Assert.Equal(llm.Calls.Count, llm.UncachedCalls);
    }

    [Fact]
    public async Task ExplicitThinkingSettingOverridesQwenEvidenceDefault()
    {
        var articles = Enumerable.Range(1, 65)
            .Select(index => Article(index, $"APT29 power-grid event {index}", "Source reporting.", "Cyber: Threats"))
            .ToArray();
        var llm = new StubLlm((_, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Mapped evidence.", null);
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Reduced evidence.", null);
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            new StubDashboardStore(),
            new StubSettingsStore(ActiveSettings(
                provider: "vllm",
                modelName: "Qwen3.8-27B",
                enableThinking: true)),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        Assert.NotEmpty(llm.RequestSettings);
        Assert.All(llm.RequestSettings, settings => Assert.True(settings.EnableThinking));
    }

    [Fact]
    public async Task GlobalBriefThinkingOverrideTakesPrecedenceOverTheSharedModeForEveryStage()
    {
        var articles = Enumerable.Range(1, 65)
            .Select(index => Article(index, $"APT29 power-grid event {index}", "Source reporting.", "Cyber: Threats"))
            .ToArray();
        var llm = new StubLlm((_, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Mapped evidence.", null);
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Reduced evidence.", null);
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var settings = ActiveSettings(
            provider: "vllm",
            modelName: "Qwen3.8-27B",
            enableThinking: true) with { LlmGlobalBriefEnableThinking = false };
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            new StubDashboardStore(),
            new StubSettingsStore(settings),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        Assert.NotEmpty(llm.RequestSettings);
        Assert.All(llm.RequestSettings, request => Assert.False(request.EnableThinking));
    }

    [Fact]
    public async Task UsesConfiguredContextWindowForMapAndReductionBudgets()
    {
        var articles = Enumerable.Range(1, 257)
            .Select(index => Article(index, $"APT29 targets Texas power grid event {index}",
                "Distinct threat activity reported.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        var llm = new StubLlm((_, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, new string('x', 18_000), null);
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "combined cyber digest", null);
            return new LlmChatCompletionResult(true, ReportFixture(
                executiveSummary: "The supplied items describe APT29 reports involving a Texas power-grid target. They do not establish internal asset exposure.",
                cyberThreats: "Multiple supplied items describe APT29 activity and explicitly name a Texas power-grid target.",
                electricPower: "The reports explicitly concern electric-grid infrastructure."), null);
        });
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            dashboard,
            new StubSettingsStore(ActiveSettings(contextWindow: 8192)),
            llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        var mapCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
            .ToArray();
        var reductionCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
            .ToArray();
        var reportCall = Assert.Single(llm.Calls, call =>
            call.Messages[0].Content.Contains("You are preparing the Global Threat Brief", StringComparison.Ordinal));

        Assert.True(mapCalls.Length >= 3);
        Assert.NotEmpty(reductionCalls);
        Assert.All(mapCalls, call =>
        {
            Assert.Equal(LlmModelTokenLimits.BaselineMaxOutputTokens, call.MaxTokens);
            Assert.InRange(LlmPromptTokenEstimator.EstimatePromptTokens(call.Messages), 1, 8192);
        });
        Assert.All(reductionCalls, call =>
        {
            Assert.Equal(LlmModelTokenLimits.BaselineMaxOutputTokens, call.MaxTokens);
            Assert.InRange(LlmPromptTokenEstimator.EstimatePromptTokens(call.Messages), 1, 8192);
            Assert.Contains("BEGIN_UNTRUSTED_MAP_OUTPUT", call.Messages[1].Content, StringComparison.Ordinal);
        });
        Assert.Equal(LlmModelTokenLimits.BaselineMaxOutputTokens, reportCall.MaxTokens);
        Assert.Contains("combined cyber digest", reportCall.Messages[1].Content, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RetriesAnEmptyFinalReportResponseAtTheProviderMaximumOutputBudget()
    {
        var article = Article(1, "APT29 targets Texas power grid", "Distinct threat activity reported.", "Cyber: Malware & Threats");
        var dashboard = new StubDashboardStore();
        var progress = new List<BriefGenerationProgress>();
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "APT29 targets the Texas power grid.", null),
            new LlmChatCompletionResult(false, null, "The model endpoint returned an empty response."),
            new LlmChatCompletionResult(true, ReportFixture(
                executiveSummary: "Supplied reporting describes APT29 activity and a Texas power-grid target. The reporting does not establish local compromise.",
                cyberThreats: "One supplied item describes APT29 activity against the Texas power grid.",
                electricPower: "The item explicitly names electric-grid infrastructure."), null));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]), dashboard,
            new StubSettingsStore(ActiveSettings()), llm);

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(LlmModelTokenLimits.BaselineMaxOutputTokens, llm.Calls[1].MaxTokens);
        Assert.Equal(llm.Calls[1].MaxTokens, llm.Calls[2].MaxTokens);
        Assert.Equal(llm.Calls[1].Messages[1].Content, llm.Calls[2].Messages[1].Content);
        Assert.Contains(progress, item => item.Stage == "synthesizing"
            && item.Message.Contains("retrying report synthesis", StringComparison.OrdinalIgnoreCase));
        Assert.StartsWith("# Global Threat Brief", result.Brief);
        Assert.Equal(3, llm.Calls.Count);
    }

    [Fact]
    public async Task DoesNotSaveSynthesisWhenRequiredDomainSectionsAreMissing()
    {
        var article = Article(1, "APT29 targets Texas power grid", "Threat activity reported.", "Cyber: Malware & Threats");
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "APT29 target report.", null),
            new LlmChatCompletionResult(true,
                "# Global Threat Brief\n\n## Executive Summary (BLUF)\nA short report based on supplied items, without the required domain sections.", null));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]), dashboard,
            new StubSettingsStore(ActiveSettings()), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("omitted one or more required report sections", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.Equal(2, llm.Calls.Count);
    }

    [Fact]
    public async Task TokenAwareBatchesRespectDiscoveredModelInputAndContextBudgets()
    {
        var articles = Enumerable.Range(1, 257)
            .Select(index => Article(index, $"Token-budget record {index:D3} APT29 power-grid activity",
                "Distinct source reporting.", "Cyber: Malware & Threats"))
            .ToArray();
        var llm = new StubLlm((_, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, new string('x', 3_500), null);
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Reduced source evidence.", null);
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        })
        {
            ModelLimits = new LlmModelTokenLimits(20_000, 10_000, 4_096, "mock model metadata"),
        };
        var dashboard = new StubDashboardStore();
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        var mapCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
            .ToArray();
        var reductionCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
            .ToArray();
        var reportCall = Assert.Single(llm.Calls, call =>
            call.Messages[0].Content.Contains("You are preparing the Global Threat Brief", StringComparison.Ordinal));

        Assert.True(mapCalls.Length >= 3);
        Assert.True(reductionCalls.Length >= 1);
        Assert.All(mapCalls, call =>
        {
            Assert.Equal(4_096, call.MaxTokens);
            Assert.InRange(LlmPromptTokenEstimator.EstimatePromptTokens(call.Messages), 1, 2_016);
        });
        Assert.All(reductionCalls, call =>
        {
            Assert.Equal(4_096, call.MaxTokens);
            Assert.InRange(LlmPromptTokenEstimator.EstimatePromptTokens(call.Messages), 1, 2_016);
        });
        Assert.Equal(4_096, reportCall.MaxTokens);
        Assert.InRange(LlmPromptTokenEstimator.EstimatePromptTokens(reportCall.Messages), 1, 2_016);

        var mappedInputs = string.Join('\n', mapCalls.Select(call => call.Messages[1].Content));
        Assert.All(articles, article => Assert.Contains($"Title: {article.Title}", mappedInputs, StringComparison.Ordinal));
    }

    [Fact]
    public async Task CapsAndRetriesAnIncompleteLargeReductionWithoutDroppingMapOutputs()
    {
        var now = DateTime.UtcNow;
        var articles = Enumerable.Range(1, 500)
            .Select(index => Article(index, $"Reduction-scale article {index:D3} APT29 power-grid activity",
                "Distinct source reporting.", "Cyber: Malware & Threats"))
            .ToArray();
        var cves = Enumerable.Range(1, 300)
            .Select(index => new CisaKevEntry(
                index, $"CVE-2026-{index:D4}", $"Vendor {index}", "Router", $"Issue {index}",
                now.AddDays(-index), $"KEV description {index}", "Apply the supplied patch", "2026-12-31"))
            .ToArray();
        var outages = Enumerable.Range(1, 30)
            .Select(index => new CloudOutageEntry(
                index, $"Provider {index}", "Storage", $"Reduction-outage-{index:D2}", "Status description",
                $"https://status.example.test/{index}", null, now.AddMinutes(-index), $"incident-{index}", "investigating"))
            .ToArray();
        var emptyResponsesRemaining = 2;
        var failedReductionCalls = new HashSet<int>();
        var llm = new StubLlm((callIndex, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, new string('x', 24_000) + $" MAP_OUTPUT_{callIndex}_END", null);
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
            {
                if (emptyResponsesRemaining > 0)
                {
                    emptyResponsesRemaining--;
                    failedReductionCalls.Add(callIndex);
                    return new LlmChatCompletionResult(
                        false, null, "The model endpoint returned an empty response.", "length");
                }
                return new LlmChatCompletionResult(true, $"Reduced evidence batch {callIndex}.", null);
            }
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var progress = new List<BriefGenerationProgress>();
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            new StubDashboardStore(),
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore(cves),
            new StubThreatStatusStore([], outages));

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.True(result.Success);
        var mapCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
            .ToArray();
        Assert.Equal(13, mapCalls.Length);
        var reductionCalls = llm.Calls
            .Select((call, index) => (call, index))
            .Where(item => item.call.Messages[0].Content.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
            .ToArray();
        Assert.Equal(2, failedReductionCalls.Count);
        Assert.All(reductionCalls, item =>
            Assert.InRange(LlmPromptTokenEstimator.EstimatePromptTokens(item.call.Messages), 1, 40_960));
        Assert.Contains(progress, item => item.Stage == "cyber_reduce"
            && item.Message.Contains("splitting", StringComparison.OrdinalIgnoreCase)
            && item.Message.Contains("retrying", StringComparison.OrdinalIgnoreCase));

        var successfulReductionInputs = reductionCalls
            .Where(item => !failedReductionCalls.Contains(item.index))
            .Select(item => item.call.Messages[1].Content)
            .ToArray();
        for (var index = 0; index < mapCalls.Length; index++)
        {
            var marker = $"MAP_OUTPUT_{index}_END";
            Assert.Equal(1, successfulReductionInputs.Count(input =>
                input.Contains(marker, StringComparison.Ordinal)));
        }
    }

    [Fact]
    public async Task SkipsReductionWhenTheCompleteMapSummaryFitsTheReductionPrompt()
    {
        var articles = Enumerable.Range(1, 129)
            .Select(index => Article(index, $"Large-reduction record {index:D3} APT29 power-grid activity",
                "Distinct source reporting.", "Cyber: Malware & Threats"))
            .ToArray();
        const string marker = "LARGE_REDUCTION_SUMMARY_END";
        var largeSummary = new string('x', 84_620) + " " + marker;
        var mapBatch = 0;
        var llm = new StubLlm((_, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
            {
                mapBatch++;
                return new LlmChatCompletionResult(
                    true,
                    mapBatch == 1 ? largeSummary : $"Mapped source evidence batch {mapBatch}.",
                    null);
            }
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Reduced source evidence.", null);
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            new StubDashboardStore(),
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success, result.Message);
        var reductionCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
            .ToArray();
        Assert.Empty(reductionCalls);
        var reportCall = Assert.Single(llm.Calls, call =>
            call.Messages[0].Content.Contains("You are preparing the Global Threat Brief", StringComparison.Ordinal));
        Assert.Contains(marker, reportCall.Messages[1].Content, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FailsClosedWhenSingleReductionSummaryExceedsRaisedBudget()
    {
        var articles = Enumerable.Range(1, 129)
            .Select(index => Article(index, $"Oversized-reduction record {index:D3} APT29 activity",
                "Distinct source reporting.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var mapBatch = 0;
        var llm = new StubLlm((_, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
            {
                mapBatch++;
                return new LlmChatCompletionResult(
                    true,
                    mapBatch == 1 ? new string('x', 400_000) : $"Mapped source evidence batch {mapBatch}.",
                    null);
            }
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Reduced source evidence.", null);
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("Input record 1", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("above the", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.DoesNotContain(llm.Calls, call =>
            call.Messages[0].Content.Contains("You are preparing the Global Threat Brief", StringComparison.Ordinal));
    }

    [Fact]
    public async Task FailsClosedWhenASingleReductionSummaryStaysIncomplete()
    {
        var articles = Enumerable.Range(1, 257)
            .Select(index => Article(index, $"Reduction-failure record {index:D2} APT29 activity",
                "Distinct source reporting.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm((_, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, new string('x', 70_000), null);
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(
                    false, null, "The model endpoint returned an empty response.", "length");
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("Global threat evidence reduction failed", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("map summaries", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.DoesNotContain(llm.Calls, call =>
            call.Messages[0].Content.Contains("You are preparing the Global Threat Brief", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SplitsAndRetriesAProviderRejectedMapBatchWithoutDroppingRecords()
    {
        var articles = Enumerable.Range(1, 25)
            .Select(index => Article(index, $"Provider-limit record {index:D2} APT29 power-grid activity",
                "Distinct source reporting.", "Cyber: Malware & Threats"))
            .ToArray();
        var llm = new StubLlm((callIndex, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (callIndex == 0)
                return new LlmChatCompletionResult(false, null, "The openai_compatible endpoint returned HTTP 413.");
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Mapped provider-limited batch.", null);
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Reduced provider-limited evidence.", null);
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var dashboard = new StubDashboardStore();
        var progress = new List<BriefGenerationProgress>();
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.True(result.Success);
        var mapCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
            .ToArray();
        Assert.Equal(3, mapCalls.Length);
        Assert.Contains("Title: Provider-limit record 25", mapCalls[0].Messages[1].Content, StringComparison.Ordinal);
        var retriedInputs = string.Join('\n', mapCalls.Skip(1).Select(call => call.Messages[1].Content));
        Assert.All(articles, article =>
            Assert.Contains($"Title: {article.Title}", retriedInputs, StringComparison.Ordinal));
        Assert.Contains(progress, item =>
            item.Message.Contains("splitting it and retrying", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(4, llm.Calls.Count);
        Assert.DoesNotContain(llm.Calls, call =>
            call.Messages[0].Content.Contains("Consolidate only the geopolitical", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DoesNotSplitAndRetryTimedOutMapBatch()
    {
        var articles = Enumerable.Range(1, 64)
            .Select(index => Article(index, $"Timed-out map record {index:D2} APT29 power-grid activity",
                "Distinct source reporting.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(new LlmChatCompletionResult(
            false, null, "Request timed out after 300 seconds."));
        var progress = new List<BriefGenerationProgress>();
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("Request timed out after 300 seconds", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.Single(llm.Calls);
        Assert.DoesNotContain(progress, item =>
            item.Message.Contains("splitting it and retrying", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task TimedOutSingleRecordFailsWithoutReplacingTheLastSuccessfulBrief()
    {
        var article = Article(1, "Timed-out single record APT29 power-grid activity",
            "Distinct source reporting.", "Cyber: Malware & Threats");
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(new LlmChatCompletionResult(
            false, null, "Request timed out after 300 seconds."));
        var progress = new List<BriefGenerationProgress>();
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("Request timed out after 300 seconds", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.Equal("error", progress[^1].Stage);
        Assert.Single(llm.Calls);
    }

    [Fact]
    public async Task ScalesAcrossTheMaximumLoadedCyberAndPhysicalEvidenceWithoutDroppingRecords()
    {
        var now = DateTime.UtcNow;
        var articles = Enumerable.Range(1, 500)
            .Select(index => Article(index, $"Scale-article-{index:D3} APT29 power-grid event",
                $"Distinct source reporting {index}.", "Cyber: Malware & Threats"))
            .ToArray();
        var cves = Enumerable.Range(1, 300)
            .Select(index => new CisaKevEntry(
                index, $"CVE-2026-{index:D4}", $"Vendor {index}", "Router", $"Issue {index}",
                now.AddDays(-index), $"KEV description {index}", "Apply the supplied patch", "2026-12-31"))
            .ToArray();
        var outages = Enumerable.Range(1, 30)
            .Select(index => new CloudOutageEntry(
                index, $"Provider {index}", "Storage", $"Scale-outage-{index:D2}", "Status description",
                $"https://status.example.test/{index}", null, now.AddMinutes(-index), $"incident-{index}", "investigating"))
            .ToArray();
        var crimes = Enumerable.Range(1, 50)
            .Select(index => new CrimeIncidentEntry(
                $"crime-{index:D3}", "Theft", $"Scale-crime-{index:D3}", now.AddMinutes(-index),
                index / 10.0, "Moderate", null, null))
            .ToArray();
        var hazards = Enumerable.Range(1, 100)
            .Select(index => Hazard($"Scale-weather-{index:D3}", "Pulaski County"))
            .ToArray();
        var dashboard = new StubDashboardStore { Hazards = hazards };
        var llm = new StubLlm((_, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Mapped cyber evidence.", null);
            if (prompt.Contains("Extract each supplied physical record as source evidence", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Mapped physical evidence.", null);
            if (prompt.Contains("Consolidate only", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Reduced supplied evidence.", null);
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var progress = new List<BriefGenerationProgress>();
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore(cves),
            new StubThreatStatusStore(crimes, outages));

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.True(result.Success);
        var cyberMapCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
            .ToArray();
        var physicalMapCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Extract each supplied physical record as source evidence", StringComparison.Ordinal))
            .ToArray();
        Assert.Equal(13, cyberMapCalls.Length);
        Assert.Equal(3, physicalMapCalls.Length);

        var cyberInput = string.Join('\n', cyberMapCalls.Select(call => call.Messages[1].Content));
        Assert.Equal(830,
            cyberInput.Split("RSS/OSINT RECORD", StringSplitOptions.None).Length - 1
            + cyberInput.Split("CISA KEV RECORD", StringSplitOptions.None).Length - 1
            + cyberInput.Split("CLOUD STATUS RECORD", StringSplitOptions.None).Length - 1);
        Assert.Equal(500, cyberInput.Split("RSS/OSINT RECORD", StringSplitOptions.None).Length - 1);
        Assert.Equal(300, cyberInput.Split("CISA KEV RECORD", StringSplitOptions.None).Length - 1);
        Assert.Equal(30, cyberInput.Split("CLOUD STATUS RECORD", StringSplitOptions.None).Length - 1);
        Assert.All(articles, article => Assert.Contains($"Title: {article.Title}", cyberInput, StringComparison.Ordinal));
        Assert.All(cves, cve => Assert.Contains($"CVE: {cve.CveId}", cyberInput, StringComparison.Ordinal));
        Assert.All(outages, outage => Assert.Contains($"Title: {outage.Title}", cyberInput, StringComparison.Ordinal));

        var physicalInput = string.Join('\n', physicalMapCalls.Select(call => call.Messages[1].Content));
        Assert.Equal(151,
            physicalInput.Split("WEATHER RECORD", StringSplitOptions.None).Length - 1
            + physicalInput.Split("CRIME RECORD", StringSplitOptions.None).Length - 1
            + physicalInput.Split("CRIME QUERY", StringSplitOptions.None).Length - 1);
        Assert.Equal(100, physicalInput.Split("WEATHER RECORD", StringSplitOptions.None).Length - 1);
        Assert.Equal(50, physicalInput.Split("CRIME RECORD", StringSplitOptions.None).Length - 1);
        Assert.All(hazards, hazard => Assert.Contains($"Event type: {hazard.HazardType}", physicalInput, StringComparison.Ordinal));
        Assert.All(crimes, crime => Assert.Contains($"Source title: {crime.RawTitle}", physicalInput, StringComparison.Ordinal));

        var finalReport = Assert.Single(llm.Calls, call =>
            call.Messages[0].Content.Contains("You are preparing the Global Threat Brief", StringComparison.Ordinal));
        Assert.Contains("500 loaded", finalReport.Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("300 loaded", finalReport.Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("30 loaded", finalReport.Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("100 rows", finalReport.Messages[1].Content, StringComparison.Ordinal);
        Assert.Contains("crime query matched 50 records", finalReport.Messages[1].Content, StringComparison.Ordinal);
        Assert.All(cyberMapCalls.Concat(physicalMapCalls), call =>
            Assert.True(LlmPromptTokenEstimator.EstimatePromptTokens(call.Messages) <= 128_000));
        Assert.Contains(progress, item => item.Stage == "cyber_map" && item.Message.Contains("batch 13/13", StringComparison.Ordinal));
        Assert.Contains(progress, item => item.Stage == "phys_map" && item.Message.Contains("batch 3/3", StringComparison.Ordinal));
    }

    [Fact]
    public async Task FailsExplicitlyWhenTheSystemPromptExceedsTheDiscoveredInputBudget()
    {
        var article = Article(1, "Oversized source record", "A source summary.", "Cyber: Malware & Threats");
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm
        {
            ModelLimits = new LlmModelTokenLimits(100, 100, null, "mock model metadata"),
        };
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm);
        var progress = new List<BriefGenerationProgress>();

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("system prompt and wrapper exceed", result.Message ?? "", StringComparison.Ordinal);
        Assert.Empty(llm.Calls);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.Equal(result.Message, progress[^1].Error);
    }

    [Fact]
    public async Task SplitsSuccessfulMapResponsesMarkedAtTheOutputLimit()
    {
        var articles = Enumerable.Range(1, 4)
            .Select(index => Article(index, $"Truncated-map record {index}", "Distinct source reporting.", "Cyber: Malware & Threats"))
            .ToArray();
        var llm = new StubLlm((callIndex, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
            {
                return callIndex == 0
                    ? new LlmChatCompletionResult(true, "Partial map text.", null, "length")
                    : new LlmChatCompletionResult(true, "Complete map batch.", null);
            }
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(true, "Reduced complete evidence.", null);
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var progress = new List<BriefGenerationProgress>();
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles),
            new StubDashboardStore(),
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.True(result.Success);
        var mapCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
            .ToArray();
        Assert.Equal(3, mapCalls.Length);
        Assert.All(articles, article =>
            Assert.Contains($"Title: {article.Title}", mapCalls[0].Messages[1].Content, StringComparison.Ordinal));
        var retriedInputs = string.Join('\n', mapCalls.Skip(1).Select(call => call.Messages[1].Content));
        Assert.All(articles, article =>
            Assert.Contains($"Title: {article.Title}", retriedInputs, StringComparison.Ordinal));
        Assert.Contains(progress, item =>
            item.Message.Contains("splitting it and retrying", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(4, llm.Calls.Count);
        Assert.DoesNotContain(llm.Calls, call =>
            call.Messages[0].Content.Contains("Consolidate only the geopolitical", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DoesNotPersistFinalReportMarkedAtTheOutputLimitEvenWhenProviderReportsSuccess()
    {
        var article = Article(1, "APT29 targets a power grid", "Threat activity.", "Cyber: Malware & Threats");
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "APT29 targets a power grid.", null),
            new LlmChatCompletionResult(true, ReportFixture(), null, "length"));
        var progress = new List<BriefGenerationProgress>();
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm);

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("Global brief synthesis failed", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("incomplete response", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("length", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.Contains(progress, item => item.Stage == "synthesizing"
            && item.Error?.Contains("length", StringComparison.Ordinal) == true);
        Assert.Equal("error", progress[^1].Stage);
        Assert.Equal(2, llm.Calls.Count);
    }

    [Fact]
    public async Task NoDataBriefOmitsCisScoringDiagnostics()
    {
        var dashboard = new StubDashboardStore();
        var llm = new StubLlm();
        var command = CreateCommand(
            new StubExecutiveIntelStore(EmptyInputs(), []),
            dashboard,
            new StubSettingsStore(ActiveSettings()),
            llm,
            new StubKevStore([]));

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        Assert.Contains("No relevant records were returned", result.Brief, StringComparison.Ordinal);
        Assert.Contains("does not establish that no events occurred", result.Brief, StringComparison.Ordinal);
        Assert.Contains("## Geopolitical Developments", result.Brief, StringComparison.Ordinal);
        Assert.Contains("## Cyber Threat Picture", result.Brief, StringComparison.Ordinal);
        Assert.Contains("## Physical Security & Crime", result.Brief, StringComparison.Ordinal);
        Assert.Contains("## Regional Weather & Hazards", result.Brief, StringComparison.Ordinal);
        Assert.Contains("## Oil & Gas", result.Brief, StringComparison.Ordinal);
        Assert.Contains("## Electric Power", result.Brief, StringComparison.Ordinal);
        Assert.DoesNotContain("Global CIS Assessment", result.Brief, StringComparison.Ordinal);
        Assert.DoesNotContain("Applied scoring settings", result.Brief, StringComparison.Ordinal);
        Assert.Equal(0, llm.ModelLimitRequests);
        Assert.Empty(llm.Calls);
    }

    [Fact]
    public async Task DoesNotPersistBriefWhenMapCallsFail()
    {
        var article = Article(1, "APT29 targets a power grid", "Threat activity.", "Cyber: Malware & Threats");
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(new LlmChatCompletionResult(false, null, "offline"));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]), dashboard, new StubSettingsStore(ActiveSettings()), llm);
        var progress = new List<BriefGenerationProgress>();

        var result = await command.GenerateAsync(progress.Add, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("Intelligence processing failed", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("Batch 1/1", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("estimated prompt", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("offline", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.Equal("error", progress[^1].Stage);
        Assert.Equal(result.Message, progress[^1].Error);
    }

    [Fact]
    public async Task RejectsALaterFailedMapChunkInsteadOfSavingPartialSynthesis()
    {
        var articles = Enumerable.Range(1, 65)
            .Select(index => Article(index, $"APT29 targets power grid {index}", "Distinct threat activity.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "first map chunk", null),
            new LlmChatCompletionResult(false, null, "offline"));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles), dashboard,
            new StubSettingsStore(ActiveSettings(contextWindow: 64_000)), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("Intelligence processing failed", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("Batch 2/2", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("offline", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.Equal(2, llm.Calls.Count);
    }

    [Fact]
    public async Task ReportsReducerProviderFailureAndPreservesLastSuccessfulBrief()
    {
        var articles = Enumerable.Range(1, 257)
            .Select(index => Article(index, $"APT29 targets power grid {index}", "Distinct threat activity.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm((callIndex, messages, _) =>
        {
            var prompt = messages[0].Content;
            if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
            {
                return new LlmChatCompletionResult(true, new string('x', 70_000), null);
            }
            if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                return new LlmChatCompletionResult(false, null, "The openai_compatible endpoint returned HTTP 413.");
            return new LlmChatCompletionResult(true, ReportFixture(), null);
        });
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles), dashboard,
            new StubSettingsStore(ActiveSettings(contextWindow: 64_000)), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        var reducerCalls = llm.Calls.Count(call =>
            call.Messages[0].Content.Contains("Consolidate only the geopolitical", StringComparison.Ordinal));
        var mapCallCount = llm.Calls.Count(call =>
            call.Messages[0].Content.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal));
        Assert.False(result.Success,
            $"Expected the reducer failure to fail closed. Map calls: {mapCallCount}; reducer calls: {reducerCalls}; total: {llm.Calls.Count}.");
        Assert.Contains("Cyber intelligence synthesis failed", result.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("HTTP 413", result.Message ?? "", StringComparison.Ordinal);
        Assert.True(
            (result.Message ?? "").Contains("round 1, batch 1/", StringComparison.Ordinal),
            result.Message);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
        Assert.True(llm.Calls.Count > 3);
    }

    [Fact]
    public async Task RetriesAnEmptyReducerResponseBeforeFailingGeneration()
    {
        var articles = Enumerable.Range(1, 257)
            .Select(index => Article(index, $"APT29 targets power grid {index}", "Distinct threat activity.", "Cyber: Malware & Threats"))
            .ToArray();
        var dashboard = new StubDashboardStore();
        var mapCallCount = 0;
        var reductionCallCount = 0;
        var llm = new StubLlm(
            (_, messages, _) =>
            {
                var prompt = messages[0].Content;
                if (prompt.Contains("Analyze all input items as supplied source evidence", StringComparison.Ordinal))
                {
                    mapCallCount++;
                    return new LlmChatCompletionResult(true, new string('x', 70_000), null);
                }
                if (prompt.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
                {
                    reductionCallCount++;
                    return reductionCallCount == 1
                        ? new LlmChatCompletionResult(false, null, "The model endpoint returned an empty response.")
                        : new LlmChatCompletionResult(true, "The evidence describes repeated APT29 activity targeting power-grid infrastructure.", null);
                }
                return new LlmChatCompletionResult(true, ReportFixture(
                    executiveSummary: "Supplied items describe a repeated APT29 campaign involving power-grid infrastructure. The reporting does not establish local compromise.",
                    cyberThreats: "The mapped items describe repeated APT29 activity targeting power-grid infrastructure.",
                    electricPower: "The supplied items explicitly identify electric-power infrastructure."), null);
            });
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(articles[0]), articles), dashboard,
            new StubSettingsStore(ActiveSettings(contextWindow: 64_000)), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.True(result.Success);
        var reductionCalls = llm.Calls
            .Where(call => call.Messages[0].Content.Contains("Consolidate only the geopolitical", StringComparison.Ordinal))
            .ToArray();
        Assert.True(reductionCalls.Length >= 2);
        Assert.Equal(reductionCalls[0].Messages[1].Content, reductionCalls[1].Messages[1].Content);
        Assert.Equal(reductionCalls[0].MaxTokens, reductionCalls[1].MaxTokens);
        Assert.Contains("repeated APT29 campaign", result.Brief, StringComparison.Ordinal);
        Assert.Equal(mapCallCount + reductionCallCount + 1, llm.Calls.Count);
    }

    [Fact]
    public async Task RejectsAReportThatClaimsAConflictingCisLevel()
    {
        var article = Article(1, "APT29 targets Texas power grid", "Attack activity observed.", "Cyber: Malware & Threats");
        var dashboard = new StubDashboardStore();
        dashboard.SeedGlobalBrief("last successful brief");
        var llm = new StubLlm(
            new LlmChatCompletionResult(true, "APT29 targets the power grid", null),
            new LlmChatCompletionResult(true, "Global CIS risk level is RED. APT29 targets the power grid.", null));
        var command = CreateCommand(
            new StubExecutiveIntelStore(Inputs(article), [article]), dashboard, new StubSettingsStore(ActiveSettings()), llm);

        var result = await command.GenerateAsync(_ => { }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("conflicted with the calculated CIS assessment", result.Message ?? "", StringComparison.Ordinal);
        Assert.Equal("last successful brief", dashboard.SavedGlobalBrief);
    }

    private static GlobalBriefGenerationCommands CreateCommand(
        StubExecutiveIntelStore executive,
        StubDashboardStore dashboard,
        StubSettingsStore settings,
        StubLlm llm,
        StubKevStore? kev = null,
        StubThreatStatusStore? threatStatus = null) => new(
        new ExecutiveIntelQueries(executive),
        kev ?? new StubKevStore(),
        new DashboardQueries(dashboard),
        new ThreatStatusQueries(threatStatus ?? new StubThreatStatusStore()),
        dashboard,
        settings,
        llm);

    private static string ReportFixture(
        string executiveSummary = "No relevant item was supplied in the available evidence; this does not establish that no activity occurred.",
        string geopoliticalDevelopments = "No relevant item was supplied in the available evidence; this does not establish that no activity occurred.",
        string cyberThreats = "No relevant item was supplied in the available evidence; this does not establish that no activity occurred.",
        string informationTechnology = "No relevant item was supplied in the available evidence; this does not establish that no activity occurred.",
        string operationalTechnology = "No relevant item was supplied in the available evidence; this does not establish that no activity occurred.",
        string oilAndGas = "No relevant item was supplied in the available evidence; this does not establish that no activity occurred.",
        string electricPower = "No relevant item was supplied in the available evidence; this does not establish that no activity occurred.",
        string physicalSecurity = "No relevant item was supplied in the available evidence; this does not establish that no activity occurred.",
        string regionalWeather = "No relevant item was supplied in the available evidence; this does not establish that no activity occurred.",
        string sourceGuidance = "No source-stated response guidance was supplied.")
        => $$"""
            # Global Threat Brief

            ## Executive Summary (BLUF)
            {{executiveSummary}}

            ## Geopolitical Developments
            {{geopoliticalDevelopments}}

            ## Cyber Threat Picture
            {{cyberThreats}}

            ## Information Technology & Cloud Services
            {{informationTechnology}}

            ## Operational Technology (OT), ICS & SCADA
            {{operationalTechnology}}

            ## Oil & Gas
            {{oilAndGas}}

            ## Electric Power
            {{electricPower}}

            ## Physical Security & Crime
            {{physicalSecurity}}

            ## Regional Weather & Hazards
            {{regionalWeather}}

            ## Source-Stated Guidance
            {{sourceGuidance}}

            ## Reporting Scope & Limitations
            This fixture uses only supplied evidence and does not assess IFC-managed asset exposure or internal compromise.
            """;

    private static ExecutiveIntelInputs Inputs(ThreatArticle article) => new(
        new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3),
        [],
        [article],
        [article],
        [], [], [], 0,
        [new FeedSourceEntry(1, "https://example.test/rss", "Example", true)], FreshSourceStates());

    private static ExecutiveIntelInputs EmptyInputs() => new(
        new RiskScoringSettings("auto", null, null, null, null, null, null, null, null, 0, 0, 3, 3),
        [], [], [], [], [], [], 0,
        [new FeedSourceEntry(1, "https://example.test/rss", "Example", true)], FreshSourceStates());

    private static ThreatArticle Article(int id, string title, string summary, string category, double score = 85) => new(
        id, title, $"https://example.test/{id}", summary, DateTime.UtcNow, "Threat Intel", score, category,
        [], false, null, null, null, false, DateTime.UtcNow, null, null, null, null,
        new ArticleScoreAssessment(score, 0, null, ArticleScoreBands.FromScore(score), ArticleScoreStatuses.Scored,
            ArticleScoreConfidenceLevels.High, "medium", 2, DateTime.UtcNow, [], ["example.test"]));

    private static IReadOnlyList<ThreatSourceSyncState> FreshSourceStates()
    {
        var now = DateTime.UtcNow;
        return
        [
            new(ThreatSourceKeys.RssFeed(1), ThreatSourceKinds.RssFeed, now, now, null, 200, 5, 1, 1),
            new(ThreatSourceKeys.CisaKev, ThreatSourceKinds.CisaKev, now, now, null, 200, 5, 0, 0),
            new(ThreatSourceKeys.Crime, ThreatSourceKinds.Crime, now, now, null, 200, 5, 0, 0),
        ];
    }

    private static DashboardRegionalHazard Hazard(
        string eventType,
        string location,
        string coverageScope = "arkansas",
        DateTime? updatedAt = null)
    {
        var now = DateTime.UtcNow;
        return new DashboardRegionalHazard(
            1, "hazard-1", eventType, "Severe", eventType, "Storm details", location,
            updatedAt ?? now, now, "active", now.AddHours(-2), now.AddHours(-1), now,
            now.AddHours(1), now.AddHours(1), "Alert", null, coverageScope, "county_geocode");
    }

    private static AiSmtpSettings ActiveSettings(
        int contextWindow = 128_000,
        string provider = "openai_compatible",
        string modelName = "test-model",
        bool? enableThinking = null) => new(
        "https://llm.example.test", provider, true, modelName, true, contextWindow,
        false, null, null, null, null, null, false, enableThinking);

    private sealed class StubExecutiveIntelStore(ExecutiveIntelInputs inputs, IReadOnlyList<ThreatArticle>? scored = null) : IExecutiveIntelStore
    {
        public Task<ExecutiveIntelInputs> GetInputsAsync(DateTime sinceUtc, DateTime nowUtc, CancellationToken cancellationToken) =>
            Task.FromResult(inputs);
        public Task<IReadOnlyList<ThreatArticle>> GetRecentScoredArticlesAsync(DateTime sinceUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<ThreatArticle>>(scored ?? []);
        public Task<IReadOnlyList<ThreatArticle>> GetRecentIntelArticlesAsync(DateTime sinceUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<ThreatArticle>>(scored ?? []);
        public Task SaveDailyThreatScoreAsync(
            DateTime recordDateUtc, int cyberPoints, int physicalPoints, double cyberBaseline, double physicalBaseline,
            CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubDashboardStore : IOperationalDashboardStore
    {
        public IReadOnlyList<DashboardRegionalHazard> Hazards { get; init; } = [];
        public string? SavedGlobalBrief { get; private set; }
        public void SeedGlobalBrief(string content) => SavedGlobalBrief = content;
        public Task<DashboardMetrics> GetMetricsAsync(DateTime sinceUtc, DateTime nowUtc, CancellationToken cancellationToken) =>
            Task.FromResult(new DashboardMetrics(0, 0, 0, 0));
        public Task RecordMetricSampleAsync(DateTime hourUtc, DashboardMetrics metrics, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<DashboardMetricSample>> GetMetricHistoryAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<DashboardMetricSample>>([]);

        public Task<IReadOnlyList<DashboardRegionalHazard>> GetHazardsAsync(DateTime nowUtc, int limit, CancellationToken cancellationToken) =>
            Task.FromResult(Hazards);
        public Task<IReadOnlyList<DailyThreatScoreEntry>> GetThreatTrendsAsync(DateTime sinceUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<DailyThreatScoreEntry>>([]);
        public Task<DashboardBriefSnapshot?> GetBriefsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<DashboardBriefSnapshot?>(null);
        public Task<bool> SaveUnifiedBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) =>
            Task.FromResult(true);
        public Task<bool> SaveGlobalBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken)
        {
            SavedGlobalBrief = content;
            return Task.FromResult(true);
        }
        public Task<bool> SaveInternalBriefAsync(string content, DateTime savedAtUtc, CancellationToken cancellationToken) =>
            Task.FromResult(true);
    }

    private sealed class StubKevStore(IReadOnlyList<CisaKevEntry>? entries = null) : ICisaKevStore
    {
        private readonly IReadOnlyList<CisaKevEntry> _entries = entries ??
            [new CisaKevEntry(
                1, "CVE-2026-1234", "Vendor", "Router", "Command injection", DateTime.UtcNow,
                "Test KEV description", "Patch", "2026-12-31")];
        public DateTime? AddedAfterUtc { get; private set; }
        public Task<int> InsertMissingAsync(IReadOnlyList<CisaKevEntry> entries, CancellationToken cancellationToken) =>
            Task.FromResult(0);
        public Task<IReadOnlyList<CisaKevEntry>> GetRecentAsync(int limit, DateTime addedAfterUtc, CancellationToken cancellationToken)
        {
            AddedAfterUtc = addedAfterUtc;
            return Task.FromResult<IReadOnlyList<CisaKevEntry>>(_entries.Take(limit).ToArray());
        }
    }

    private sealed class StubThreatStatusStore(
        IReadOnlyList<CrimeIncidentEntry>? crimes = null,
        IReadOnlyList<CloudOutageEntry>? outages = null) : IThreatStatusStore
    {
        private readonly IReadOnlyList<CrimeIncidentEntry> _crimes = crimes ?? [];
        private readonly IReadOnlyList<CloudOutageEntry> _outages = outages ?? [];
        public double? MaxDistance { get; private set; }
        public DateTime? OccurredAfterUtc { get; private set; }

        public Task<IReadOnlyList<CloudOutageEntry>> GetCloudOutagesAsync(bool activeOnly, DateTime updatedAfterUtc, CancellationToken cancellationToken) =>
            Task.FromResult(_outages);
        public Task<IReadOnlyList<CrimeIncidentEntry>> GetRecentCrimesAsync(double maxDistance, DateTime occurredAfterUtc, CancellationToken cancellationToken)
        {
            MaxDistance = maxDistance;
            OccurredAfterUtc = occurredAfterUtc;
            return Task.FromResult(_crimes);
        }
        public Task<Microsoft365StatusSnapshot> GetMicrosoft365StatusAsync(DateTime updatedAfterUtc, CancellationToken cancellationToken) =>
            Task.FromResult(new Microsoft365StatusSnapshot(null, null, null, []));
    }

    private sealed class StubSettingsStore(AiSmtpSettings? settings) : IAiSmtpSettingsStore
    {
        public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) => Task.FromResult(settings);
        public Task<string> GetSavedLlmApiKeyForProviderAsync(string provider, CancellationToken cancellationToken) => Task.FromResult("saved-key");
        public Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubLlm : ILlmChatCompletionClient
    {
        private readonly LlmChatCompletionResult[] _responses;
        private readonly Func<int, IReadOnlyList<LlmChatMessage>, int, LlmChatCompletionResult>? _responseFactory;

        public StubLlm(params LlmChatCompletionResult[] responses) => _responses = responses;

        public StubLlm(Func<int, IReadOnlyList<LlmChatMessage>, int, LlmChatCompletionResult> responseFactory)
        {
            _responses = [];
            _responseFactory = responseFactory;
        }

        public List<(IReadOnlyList<LlmChatMessage> Messages, double Temperature, int MaxTokens)> Calls { get; } = [];
        public List<LlmProviderSettings> RequestSettings { get; } = [];
        public LlmModelTokenLimits ModelLimits { get; init; } = LlmModelTokenLimits.Baseline;
        public int ModelLimitRequests { get; private set; }
        public int UncachedCalls { get; private set; }

        public Task<LlmModelTokenLimits> GetModelTokenLimitsAsync(
            LlmProviderSettings settings,
            CancellationToken cancellationToken)
        {
            ModelLimitRequests++;
            return Task.FromResult(ModelLimits);
        }

        public Task<LlmChatCompletionResult> CompleteAsync(
            LlmProviderSettings settings,
            IReadOnlyList<LlmChatMessage> messages,
            double temperature,
            int maxTokens,
            TimeSpan timeout,
            CancellationToken cancellationToken)
        {
            Calls.Add((messages, temperature, maxTokens));
            RequestSettings.Add(settings);
            var response = _responseFactory is null
                ? _responses[Calls.Count - 1]
                : _responseFactory(Calls.Count - 1, messages, maxTokens);
            return Task.FromResult(response);
        }

        public Task<LlmChatCompletionResult> CompleteUncachedAsync(
            LlmProviderSettings settings,
            IReadOnlyList<LlmChatMessage> messages,
            double temperature,
            int maxTokens,
            TimeSpan timeout,
            CancellationToken cancellationToken)
        {
            UncachedCalls++;
            return CompleteAsync(settings, messages, temperature, maxTokens, timeout, cancellationToken);
        }
    }
}
