namespace NocIfc.Application.Abstractions.Llm;

public sealed record LlmChatMessage(string Role, string Content);

public sealed record LlmChatCompletionResult(
    bool Success,
    string? Content,
    string? Error,
    string? FinishReason = null);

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
}
