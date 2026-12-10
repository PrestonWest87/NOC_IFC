using System.Text.Json;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Api.Controllers;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class RssSettingsReliabilityContractsTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    [Theory]
    [InlineData("unknown")]
    [InlineData("low")]
    [InlineData("medium")]
    [InlineData("high")]
    public void FeedReadContractIncludesReliabilityTier(string tier)
    {
        var response = FeedSourceResponse.From(new FeedSourceEntry(1, "https://example.test/rss", "Example", true, tier));
        using var json = JsonDocument.Parse(JsonSerializer.Serialize(response, WebJson));
        Assert.Equal(tier, json.RootElement.GetProperty("reliability_tier").GetString());
    }

    [Fact]
    public void ReliabilityTierUpdateContractRequiresOnlyTheTierField()
    {
        var request = JsonSerializer.Deserialize<FeedReliabilityTierUpdateRequest>(
            "{\"reliability_tier\":\"high\"}", WebJson);
        Assert.Equal("high", request?.ReliabilityTier);
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<FeedReliabilityTierUpdateRequest>(
            "{\"reliability_tier\":\"high\",\"is_active\":false}", WebJson));
    }

    [Fact]
    public void ReliabilityWritesRemainAdministratorOnly()
    {
        var method = typeof(SettingsReferenceDirectoriesAdminController)
            .GetMethod(nameof(SettingsReferenceDirectoriesAdminController.UpdateFeedReliabilityTier));
        var import = typeof(SettingsReferenceDirectoriesAdminController)
            .GetMethod(nameof(SettingsReferenceDirectoriesAdminController.ImportFeeds));

        Assert.NotNull(method);
        Assert.NotNull(method!.GetCustomAttributes(typeof(RequireAdministratorAttribute), inherit: true).SingleOrDefault());
        Assert.NotNull(import);
        Assert.NotNull(import!.GetCustomAttributes(typeof(RequireAdministratorAttribute), inherit: true).SingleOrDefault());
    }
}
