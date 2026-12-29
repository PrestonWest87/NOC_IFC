namespace NocIfc.Application.Abstractions.Llm;

public sealed record PlannableUnit<T>(
    string UnitId,
    T Payload,
    string RenderedText,
    int TokenCount,
    double SalienceScore,
    string DomainTag);

public sealed record LlmBatchPlan<T>(
    bool IsSinglePass,
    IReadOnlyList<PlannableUnit<T>> Units,
    IReadOnlyList<IReadOnlyList<PlannableUnit<T>>> Batches,
    int InputCapTokens,
    int BasePromptTokens,
    int TotalUnitTokens);

public sealed class LlmUnitTooLargeException(string unitId, int tokenCount, int maximumTokens)
    : InvalidOperationException(
        $"Input unit '{unitId}' requires {tokenCount:N0} tokens, exceeding its {maximumTokens:N0}-token budget.")
{
    public string UnitId { get; } = unitId;
    public int TokenCount { get; } = tokenCount;
    public int MaximumTokens { get; } = maximumTokens;
}
