namespace NocIfc.Application.Abstractions.Llm;

public sealed record LlmChatMessage(string Role, string Content);

public sealed record LlmTokenUsage(
    long? PromptTokens,
    long? CompletionTokens,
    long? TotalTokens,
    long? ReasoningTokens,
    long? CachedPromptTokens)
{
    public static LlmTokenUsage? Combine(LlmTokenUsage? first, LlmTokenUsage? second)
    {
        if (first is null) return second;
        if (second is null) return first;
        return new LlmTokenUsage(
            Sum(first.PromptTokens, second.PromptTokens),
            Sum(first.CompletionTokens, second.CompletionTokens),
            Sum(first.TotalTokens, second.TotalTokens),
            Sum(first.ReasoningTokens, second.ReasoningTokens),
            Sum(first.CachedPromptTokens, second.CachedPromptTokens));
    }

    private static long? Sum(long? first, long? second) =>
        first is null && second is null ? null : (first ?? 0) + (second ?? 0);
}

public sealed record LlmChatCompletionResult(
    bool Success,
    string? Content,
    string? Error,
    string? FinishReason = null,
    LlmTokenUsage? Usage = null);

public interface ILlmChatCompletionClient
{
    Task<LlmModelTokenLimits> GetModelTokenLimitsAsync(
        LlmProviderSettings settings,
        CancellationToken cancellationToken) =>
        Task.FromResult(LlmModelTokenLimits.Baseline);

    Task<LlmChatCompletionResult> CompleteAsync(
        LlmProviderSettings settings,
        IReadOnlyList<LlmChatMessage> messages,
        double temperature,
        int maxTokens,
        TimeSpan timeout,
        CancellationToken cancellationToken);

    Task<LlmChatCompletionResult> CompleteUncachedAsync(
        LlmProviderSettings settings,
        IReadOnlyList<LlmChatMessage> messages,
        double temperature,
        int maxTokens,
        TimeSpan timeout,
        CancellationToken cancellationToken) =>
        CompleteAsync(settings, messages, temperature, maxTokens, timeout, cancellationToken);
}
