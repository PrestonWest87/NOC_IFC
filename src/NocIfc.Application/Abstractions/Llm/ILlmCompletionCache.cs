namespace NocIfc.Application.Abstractions.Llm;

public sealed record CachedLlmCompletion(string Content, string? FinishReason);

public interface ILlmCompletionCache
{
    Task<CachedLlmCompletion?> GetAsync(
        string fingerprint,
        DateTime nowUtc,
        CancellationToken cancellationToken);

    Task StoreAsync(
        string fingerprint,
        string provider,
        string model,
        string content,
        string? finishReason,
        DateTime createdAtUtc,
        DateTime expiresAtUtc,
        CancellationToken cancellationToken);
}
