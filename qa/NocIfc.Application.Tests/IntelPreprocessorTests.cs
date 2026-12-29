using NocIfc.Application.Intelligence.Preprocessing;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class IntelPreprocessorTests
{
    [Fact]
    public void DeduplicatesReprintsAndRetainsEveryContributingSourceAndDomain()
    {
        var preprocessor = new IntelPreprocessor();
        var first = Item(
            "article-a",
            "source-a",
            "Cyber",
            "Vendor advisory names CVE-2026-1234 affecting a grid control device.",
            "The vendor says operators should apply the patch after reviewing the release notes.");
        var reprint = Item(
            "article-b",
            "source-b",
            "Operational Technology",
            first.Title,
            first.Content) with
        {
            Url = "https://example.test/advisory?utm_source=feed",
            Corroboration = new IntelCorroborationMetadata
            {
                Count = 2,
                SourceIds = ["source-c"],
                ItemIds = ["article-c"]
            }
        };
        var firstWithCanonicalUrl = first with { Url = "https://example.test/advisory?utm_medium=rss" };

        var result = preprocessor.Preprocess(
            [firstWithCanonicalUrl, reprint],
            Options(maxTokens: 2_000, maxItemTokens: 500, query: "grid control CVE"));

        var selected = Assert.Single(result.Items);
        Assert.Equal(1, selected.DuplicateCount);
        Assert.Equal(
            new[] { "article-a", "article-b" },
            selected.ContributingItemIds.OrderBy(value => value, StringComparer.Ordinal));
        Assert.Equal(
            new[] { "source-a", "source-b", "source-c" },
            selected.SourceIds.OrderBy(value => value, StringComparer.Ordinal));
        Assert.Contains("Cyber", selected.Domains);
        Assert.Contains("Operational Technology", selected.Domains);
        Assert.Contains("CVE-2026-1234", selected.CveIds);
        Assert.Contains("CVE:CVE-2026-1234", selected.EntityTags);
        Assert.Equal(2, selected.CorroborationContributions.Count);
    }

    [Fact]
    public void PreprocessingIsDeterministicAcrossInputOrdering()
    {
        var items = new[]
        {
            Item("one", "source-1", "Cyber", "CISA reports a new router vulnerability.", "Apply the vendor patch."),
            Item("two", "source-2", "Cloud", "Cloud service reports a regional outage.", "The provider is investigating."),
            Item("three", "source-3", "Physical", "Arkansas storm warning affects Pulaski County.", "The warning remains active.")
        };
        var preprocessor = new IntelPreprocessor();
        var options = Options(maxTokens: 800, maxItemTokens: 300, query: "Arkansas router cloud");

        var first = preprocessor.Preprocess(items, options);
        var second = preprocessor.Preprocess(items.Reverse().ToArray(), options);

        Assert.Equal(
            first.Items.Select(ItemSignature),
            second.Items.Select(ItemSignature));
        Assert.Equal(
            first.TopicClusters.Select(ClusterSignature),
            second.TopicClusters.Select(ClusterSignature));
        Assert.Equal(first.EstimatedTokenCount, second.EstimatedTokenCount);
    }

    [Fact]
    public void KeepsAvailableDomainFloorsWithinTheTokenBudget()
    {
        var items = new[]
        {
            Item("ot", "s1", "Cyber", "SCADA PLC access is affected by a vendor advisory.", "Apply the supplied patch.")
                with { IsOperationalTechnology = true },
            Item("ark-weather", "s2", "Weather", "Arkansas severe storm warning.", "NWS warns of flooding in Pulaski County.")
                with { IsHazard = true, Region = "Arkansas" },
            Item("kev", "s3", "CISA KEV", "Known exploited CVE-2026-1111.", "CISA KEV catalog entry.")
                with { IsKnownExploitedVulnerability = true },
            Item("cloud", "s4", "Cloud", "Microsoft Azure service interruption.", "Azure reports investigating.")
                with { IsCloudService = true },
            Item("noise", "s5", "General", "Routine release note for a small utility.", "No operational signal.")
        };
        var result = new IntelPreprocessor().Preprocess(
            items,
            Options(maxTokens: 500, maxItemTokens: 120, query: "routine utility"));
        var selected = result.Items.SelectMany(item => item.SelectionFloors).ToHashSet();

        Assert.Contains(IntelSelectionFloor.OtIcs, selected);
        Assert.Contains(IntelSelectionFloor.ArkansasHazard, selected);
        Assert.Contains(IntelSelectionFloor.Kev, selected);
        Assert.Contains(IntelSelectionFloor.Cloud, selected);
        Assert.True(result.EstimatedTokenCount <= 500);
        Assert.All(result.Items, item => Assert.True(item.EstimatedTokens <= 120));
    }

    [Fact]
    public void FuzzyMatchingMergesNearIdenticalTextButKeepsDistinctRelatedReporting()
    {
        var first = Item(
            "first",
            "source-a",
            "Cyber",
            "Vendor Alpha warns that CVE-2026-2020 affects remote access gateways.",
            "The vendor reports that exploitation was observed and directs customers to install the security patch.");
        var nearDuplicate = Item(
            "second",
            "source-b",
            "Cyber",
            "Vendor Alpha warns CVE-2026-2020 affects remote access gateway devices.",
            "The vendor reports exploitation was observed and directs customers to install the security patch.");
        var distinct = Item(
            "third",
            "source-c",
            "Cyber",
            "Vendor Alpha warns CVE-2026-2020 affects remote access gateways.",
            "The vendor states that a separate management interface is affected and recommends restricting network exposure.");

        var result = new IntelPreprocessor().Preprocess(
            [first, nearDuplicate, distinct],
            Options(maxTokens: 2_000, maxItemTokens: 500, query: "CVE-2026-2020 remote access"));

        Assert.Equal(2, result.DeduplicatedCount);
        Assert.Equal(2, result.Items.Count);
        Assert.Contains(result.Items, item => item.DuplicateCount == 1);
        Assert.Contains(result.Items, item => item.ContributingItemIds.Contains("third"));
    }

    [Fact]
    public void CompressionDoesNotPadWithUnrelatedSentencesWhenNoSentenceHasSignal()
    {
        var source = Item(
            "unrelated",
            "source",
            "General",
            "Routine facilities report",
            "The municipal office updated its lobby hours. The cafeteria changed the weekly lunch menu.")
            with { RelevanceScore = 1d };

        var result = new IntelPreprocessor().Preprocess(
            [source],
            Options(maxTokens: 200, maxItemTokens: 45, query: "electric grid outage"));

        var selected = Assert.Single(result.Items);
        Assert.Empty(selected.Content);
        Assert.Equal(selected.CompressedTitle, selected.PromptText);
        Assert.DoesNotContain("lobby hours", selected.PromptText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("lunch menu", selected.PromptText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void HandlesEmptyInputsAndZeroOutputBudgetWithoutCallingExternalCode()
    {
        var preprocessor = new IntelPreprocessor();

        var empty = preprocessor.Preprocess([], Options(maxTokens: 0, maxItemTokens: 1, query: "empty"));
        var noBudget = preprocessor.Preprocess(
            [Item("one", "source", "Cyber", "CVE-2026-1234 advisory.", "Patch.")],
            Options(maxTokens: 0, maxItemTokens: 1, query: "CVE-2026-1234"));

        Assert.Empty(empty.Items);
        Assert.Empty(empty.TopicClusters);
        Assert.Equal(0, empty.InputCount);
        Assert.Empty(noBudget.Items);
        Assert.Equal(1, noBudget.DroppedCount);
        Assert.Equal(0, noBudget.EstimatedTokenCount);
    }

    private static IntelPreprocessorOptions Options(int maxTokens, int maxItemTokens, string query) =>
        new()
        {
            MaxOutputTokens = maxTokens,
            MaxItemTokens = maxItemTokens,
            MaxSelectedItems = 100,
            Query = query,
            TokenCounter = text => text.Length
        };

    private static RawIntelItem Item(
        string id,
        string sourceId,
        string domain,
        string title,
        string content) =>
        new()
        {
            Id = id,
            SourceId = sourceId,
            SourceName = sourceId,
            Domain = domain,
            Title = title,
            Summary = content,
            Content = content,
            PublishedAt = new DateTimeOffset(2026, 12, 27, 12, 0, 0, TimeSpan.Zero),
            Tags = [],
            Metadata = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["source-id"] = sourceId
            }
        };

    private static string ItemSignature(PreprocessedIntelItem item) =>
        string.Join(
            "|",
            item.Id,
            item.SourceId,
            item.Domain,
            string.Join(',', item.SourceIds),
            string.Join(',', item.CveIds),
            item.PromptText,
            item.EstimatedTokens,
            item.SelectionRank);

    private static string ClusterSignature(PreprocessedIntelTopicCluster cluster) =>
        string.Join("|", cluster.Id, cluster.Domain, string.Join(',', cluster.ItemIds));
}
