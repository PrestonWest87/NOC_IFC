namespace NocIfc.Application.Abstractions.Llm;

public sealed record LlmBudgetProfile(
    int DiscoveredInputLimit,
    int ConfiguredContextPreference,
    int ReservedOutputTokens,
    int ContextRotSoftCapTokens = 32_000,
    int ContextSafetyReserveTokens = 1_024)
{
    public static LlmBudgetProfile FromModelLimits(
        LlmModelTokenLimits modelLimits,
        int? configuredContextPreference,
        int reservedOutputTokens,
        int contextRotSoftCapTokens = 32_000)
    {
        ArgumentNullException.ThrowIfNull(modelLimits);
        var discoveredInput = modelLimits.MaxContextTokens is > 0
            ? Math.Min(modelLimits.MaxInputTokens, modelLimits.MaxContextTokens.Value)
            : modelLimits.MaxInputTokens;
        var contextSafetyReserve = modelLimits.MaxContextTokens is > 0
            ? LlmModelTokenLimits.ContextSafetyReserveTokens(modelLimits.MaxContextTokens.Value)
            : 0;
        return new LlmBudgetProfile(
            discoveredInput,
            configuredContextPreference is > 0
                ? configuredContextPreference.Value
                : LlmModelTokenLimits.DefaultInputBudgetTokens,
            reservedOutputTokens,
            contextRotSoftCapTokens,
            contextSafetyReserve);
    }

    public int HardInputCapTokens
    {
        get
        {
            Validate();
            return Math.Max(
                0,
                Math.Min(DiscoveredInputLimit, ConfiguredContextPreference)
                    - ReservedOutputTokens
                    - ContextSafetyReserveTokens);
        }
    }

    public int SinglePassInputCapTokens =>
        Math.Min(HardInputCapTokens, ContextRotSoftCapTokens);

    public void Validate()
    {
        if (DiscoveredInputLimit <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(DiscoveredInputLimit));
        }
        if (ConfiguredContextPreference <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(ConfiguredContextPreference));
        }
        if (ReservedOutputTokens < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(ReservedOutputTokens));
        }
        if (ContextRotSoftCapTokens <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(ContextRotSoftCapTokens));
        }
        if (ContextSafetyReserveTokens < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(ContextSafetyReserveTokens));
        }
    }
}
