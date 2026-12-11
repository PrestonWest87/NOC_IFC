using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class KeywordScorerTests
{
    [Fact]
    public void ScoreSumsMatchingKeywordWeightsAndCapsAtOneHundred()
    {
        var result = KeywordScorer.Score(
            "NETWORK outage detected",
            [new KeywordWeight("outage", 80), new KeywordWeight("network", 40), new KeywordWeight("unused", 100)]);

        Assert.Equal(100, result.Score);
        Assert.Equal(new[] { "outage", "network" }, result.Reasons);
    }

    [Theory]
    [InlineData("He said the source was fine", false)]
    [InlineData("New AI agents abuse RCE flaws", true)]
    [InlineData("Attackers exploited the bug", true)]
    [InlineData("Supply-chain attack on npm", true)]
    public void MatchesWholeWordsWithSimpleSuffixesOnly(string text, bool matches)
    {
        var result = KeywordScorer.Score(text, [new KeywordWeight("ai", 10), new KeywordWeight("rce", 10), new KeywordWeight("exploit", 10), new KeywordWeight("attack", 10)]);

        Assert.Equal(matches, result.Score > 0);
    }

    [Fact]
    public void MatchesMultiWordAndHyphenatedKeywords()
    {
        var result = KeywordScorer.Score("A zero-day hit critical infrastructure.", [new KeywordWeight("zero-day", 30), new KeywordWeight("critical infrastructure", 30)]);

        Assert.Equal(new[] { "zero-day", "critical infrastructure" }, result.Reasons);
    }
}
