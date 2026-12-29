using System.Collections.Concurrent;
using System.Collections.Generic;
using Microsoft.Extensions.Logging;
using NocIfc.Application.Abstractions.Llm;

namespace NocIfc.Infrastructure.Integrations.Llm;

/// <summary>
/// Short-lived persistent memoization for successful, complete LLM responses.
/// Cache failures are fail-open; provider failures and incomplete responses are never cached.
/// </summary>
public sealed class CachedLlmChatCompletionClient(
    ProviderAwareLlmClient inner,
    ILlmCompletionCache cache,
    ILogger<CachedLlmChatCompletionClient> logger) : ILlmChatCompletionClient
{
    private static readonly TimeSpan CacheLifetime = TimeSpan.FromHours(6);
    private const int MaximumCachedContentCharacters = 1_000_000;
    private static readonly HashSet<string> IncompleteFinishReasons = new(StringComparer.OrdinalIgnoreCase)
    {
        "length",
        "max_tokens",
        "max_output_tokens",
        "max_completion_tokens",
        "max_new_tokens",
        "max_length",
        "token_limit",
        "token_limit_reached",
        "output_limit",
        "output_limit_reached",
    };
    private static readonly ConcurrentDictionary<string, Lazy<Task<LlmChatCompletionResult>>> InFlight =
        new(StringComparer.Ordinal);

    public Task<LlmModelTokenLimits> GetModelTokenLimitsAsync(
        LlmProviderSettings settings,
        CancellationToken cancellationToken) =>
        inner.GetModelTokenLimitsAsync(settings, cancellationToken);

    public async Task<LlmChatCompletionResult> CompleteAsync(
        LlmProviderSettings settings,
        IReadOnlyList<LlmChatMessage> messages,
        double temperature,
        int maxTokens,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var requestMessages = messages.ToArray();
        var fingerprint = LlmCompletionFingerprint.Create(settings, requestMessages, temperature, maxTokens);
        var cached = await TryGetAsync(fingerprint, cancellationToken).ConfigureAwait(false);
        if (cached is not null)
        {
            return new LlmChatCompletionResult(true, cached.Content, null, cached.FinishReason);
        }

        var pending = InFlight.GetOrAdd(
            fingerprint,
            _ => new Lazy<Task<LlmChatCompletionResult>>(
                () => ExecuteAndCacheAsync(
                    fingerprint, settings, requestMessages, temperature, maxTokens, timeout, CancellationToken.None),
                LazyThreadSafetyMode.ExecutionAndPublication));
        var sharedCompletion = pending.Value;
        _ = sharedCompletion.ContinueWith(
            completed =>
            {
                _ = completed.Exception;
                InFlight.TryRemove(new KeyValuePair<string, Lazy<Task<LlmChatCompletionResult>>>(
                    fingerprint, pending));
            },
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

        // A caller can cancel its wait without cancelling the shared provider request for other callers.
        return await sharedCompletion.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    public Task<LlmChatCompletionResult> CompleteUncachedAsync(
        LlmProviderSettings settings,
        IReadOnlyList<LlmChatMessage> messages,
        double temperature,
        int maxTokens,
        TimeSpan timeout,
        CancellationToken cancellationToken) =>
        inner.CompleteAsync(settings, messages, temperature, maxTokens, timeout, cancellationToken);

    private async Task<LlmChatCompletionResult> ExecuteAndCacheAsync(
        string fingerprint,
        LlmProviderSettings settings,
        IReadOnlyList<LlmChatMessage> messages,
        double temperature,
        int maxTokens,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var cached = await TryGetAsync(fingerprint, cancellationToken).ConfigureAwait(false);
        if (cached is not null)
        {
            return new LlmChatCompletionResult(true, cached.Content, null, cached.FinishReason);
        }

        var result = await inner.CompleteAsync(
            settings, messages, temperature, maxTokens, timeout, cancellationToken).ConfigureAwait(false);
        if (!IsCacheable(result))
        {
            return result;
        }

        var nowUtc = DateTime.UtcNow;
        try
        {
            await cache.StoreAsync(
                fingerprint,
                settings.Provider,
                settings.ModelName,
                result.Content!,
                result.FinishReason,
                nowUtc,
                nowUtc.Add(CacheLifetime),
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            logger.LogWarning(
                exception,
                "Could not persist a completed LLM response in the local completion cache.");
        }

        return result;
    }

    private async Task<CachedLlmCompletion?> TryGetAsync(
        string fingerprint,
        CancellationToken cancellationToken)
    {
        try
        {
            return await cache.GetAsync(fingerprint, DateTime.UtcNow, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            logger.LogWarning(
                exception,
                "Could not read the local LLM completion cache; continuing with provider inference.");
            return null;
        }
    }

    private static bool IsCacheable(LlmChatCompletionResult result) =>
        result.Success
        && !string.IsNullOrWhiteSpace(result.Content)
        && result.Content.Length <= MaximumCachedContentCharacters
        && (result.FinishReason is null
            || !IncompleteFinishReasons.Contains(result.FinishReason.Trim()));
}
