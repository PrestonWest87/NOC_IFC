namespace NocIfc.Application.Abstractions.Llm;

public sealed record LlmProviderSettings(
    string Provider,
    string Endpoint,
    string ApiKey,
    string ModelName,
    bool? EnableThinking = null)
{
    public LlmProviderSettings WithBriefThinkingOverride(bool? enableThinkingOverride) =>
        this with { EnableThinking = enableThinkingOverride ?? EnableThinking };
}

public sealed record LlmConnectionTestResult(bool Success, string Message);

public interface ILlmConnectionTester
{
    Task<LlmConnectionTestResult> TestAsync(
        LlmProviderSettings settings,
        CancellationToken cancellationToken);
}
