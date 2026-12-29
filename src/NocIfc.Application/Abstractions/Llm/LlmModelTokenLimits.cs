namespace NocIfc.Application.Abstractions.Llm;

public sealed record LlmModelTokenLimits(
    int MaxInputTokens,
    int MaxOutputTokens,
    int? MaxContextTokens,
    string Source)
{
    public const int BaselineMaxInputTokens = 245_760;
    public const int BaselineMaxOutputTokens = 16_384;
    public const int DefaultInputBudgetTokens = 128_000;

    public static LlmModelTokenLimits Baseline { get; } = new(
        BaselineMaxInputTokens,
        BaselineMaxOutputTokens,
        null,
        "baseline fallback");

    public int ClampInputBudget(
        int? preferredInputTokens = null,
        int reservedOutputTokens = 0)
    {
        var maxInput = Math.Max(1, MaxInputTokens);
        var preferred = preferredInputTokens is > 0
            ? preferredInputTokens.Value
            : Math.Min(DefaultInputBudgetTokens, maxInput);
        var inputBudget = Math.Min(preferred, maxInput);
        if (MaxContextTokens is int maxContextTokens && maxContextTokens > 0)
        {
            var outputReserve = Math.Clamp(
                reservedOutputTokens,
                0,
                MaximumOutputBudget);
            var availableInput = maxContextTokens - outputReserve - ContextSafetyReserveTokens(maxContextTokens);
            inputBudget = (int)Math.Min(inputBudget, Math.Max(1L, availableInput));
        }
        return Math.Max(1, inputBudget);
    }

    public int ClampInputBudgetForOutput(int? preferredInputTokens = null)
    {
        var inputBudget = ClampInputBudget(preferredInputTokens);
        if (MaxContextTokens is not > 0)
        {
            return inputBudget;
        }

        var contextCapacity = Math.Min(inputBudget, MaxContextTokens.Value);
        var outputReserve = Math.Min(MaximumOutputBudget, contextCapacity / 2);
        return ClampInputBudget(preferredInputTokens, outputReserve);
    }

    public int MaximumOutputBudget => Math.Max(
        1,
        MaxContextTokens is > 0
            ? Math.Min(MaxOutputTokens, MaxContextTokens.Value)
            : MaxOutputTokens);

    public int ClampOutputBudget(int requestedOutputTokens) =>
        Math.Max(1, Math.Min(requestedOutputTokens, MaximumOutputBudget));

    public static int ContextSafetyReserveTokens(int maxContextTokens) =>
        Math.Min(2_048, Math.Max(64, maxContextTokens / 100));
}
