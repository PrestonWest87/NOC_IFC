using NocIfc.Application.Abstractions.Llm;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class LlmBatchPlannerTests
{
    [Fact]
    public void UsesOfflineTokenizerForModernQwenAndLegacyOpenAiModels()
    {
        var counter = TiktokenLlmTokenCounter.Shared;
        var text = string.Join(
            ' ',
            Enumerable.Range(0, 100).Select(index => $"CVE-2026-{index:D6} affected-product vulnerability"));

        var modernCount = counter.CountTextTokens(text, "qwen4-instruct");
        Assert.True(modernCount > 0);
        Assert.Equal(modernCount, counter.CountTextTokens(text, "gpt-4.1"));
        Assert.NotEqual(modernCount, counter.CountTextTokens(text, "gpt-4-0613"));
        Assert.True(counter.CountChatTokens("system prompt", "user evidence", "qwen4-instruct") > 0);
    }

    [Fact]
    public void ReturnsOneAttentionOrderedBatchWhenAllEvidenceFits()
    {
        var planner = new LlmBatchPlanner(new CharacterCounter());
        var units = new[]
        {
            Unit("a", 1, 5),
            Unit("b", 1, 4),
            Unit("c", 1, 3),
            Unit("d", 1, 2),
            Unit("e", 1, 1),
        };

        var plan = planner.Plan(units, "sys", "", Profile(200), "qwen4");

        Assert.True(plan.IsSinglePass);
        Assert.Single(plan.Batches);
        Assert.Equal(new[] { "a", "c", "e", "d", "b" }, plan.Batches[0].Select(unit => unit.UnitId));
    }

    [Fact]
    public void UsesFirstFitDecreasingPackingWithoutDroppingUnits()
    {
        var planner = new LlmBatchPlanner(new CharacterCounter());
        var units = new[]
        {
            Unit("a", 10, 4),
            Unit("b", 20, 3),
            Unit("c", 20, 2),
            Unit("d", 10, 1),
        };

        var plan = planner.Plan(units, "s", "", Profile(50, reservedOutput: 5), "qwen4");

        Assert.False(plan.IsSinglePass);
        Assert.Equal(2, plan.Batches.Count);
        Assert.Equal(4, plan.Batches.Sum(batch => batch.Count));
        Assert.All(plan.Batches, batch =>
            Assert.True(batch.Sum(unit => unit.TokenCount) + plan.BasePromptTokens <= plan.InputCapTokens));
    }

    [Fact]
    public void RejectsAnOversizedUnitInsteadOfSilentlyDroppingOrOverrunningIt()
    {
        var planner = new LlmBatchPlanner(new CharacterCounter());

        Assert.Throws<LlmUnitTooLargeException>(() =>
            planner.Plan([Unit("large", 50, 1)], "s", "", Profile(45, reservedOutput: 5), "qwen4"));
    }

    [Fact]
    public void SkipsReduceOnlyWhenTheCompleteFinalPromptFits()
    {
        var planner = new LlmBatchPlanner(new CharacterCounter());
        var profile = Profile(300);

        Assert.True(planner.ShouldSkipReduce(["map output"], "final system", "deterministic facts", profile));
        Assert.False(planner.ShouldSkipReduce(
            [new string('x', 500)], "final system", "deterministic facts", profile));
    }

    [Fact]
    public async Task SplitFallbackReturnsEverySuccessfulLeafAndNeverHidesFailures()
    {
        var planner = new LlmBatchPlanner(new CharacterCounter());
        var inputs = new[] { "a", "b", "c", "d" };
        var calls = 0;

        var results = await planner.ExecuteWithSplitFallbackAsync(
            inputs,
            batch =>
            {
                calls++;
                var response = batch.Count > 1
                    ? new LlmChatCompletionResult(false, null, "context limit", "length")
                    : new LlmChatCompletionResult(true, $"processed {batch[0]}", null);
                return Task.FromResult(response);
            },
            CancellationToken.None);

        Assert.Equal(7, calls);
        Assert.Equal(4, results.Count);
        Assert.All(results, result => Assert.True(result.Success));
        Assert.Equal(
            new[] { "processed a", "processed b", "processed c", "processed d" },
            results.Select(result => result.Content));
    }

    private static LlmBudgetProfile Profile(int limit, int reservedOutput = 0) =>
        new(limit, limit, reservedOutput, ContextRotSoftCapTokens: 32_000, ContextSafetyReserveTokens: 0);

    private static PlannableUnit<string> Unit(string id, int tokens, double salience) =>
        new(id, id, id, tokens, salience, "cyber");

    private sealed class CharacterCounter : ILlmTokenCounter
    {
        public int CountTextTokens(string text, string? modelName = null) => text.Length;

        public int CountChatTokens(string systemPrompt, string userPrompt, string? modelName = null) =>
            systemPrompt.Length + userPrompt.Length + 11;
    }
}
