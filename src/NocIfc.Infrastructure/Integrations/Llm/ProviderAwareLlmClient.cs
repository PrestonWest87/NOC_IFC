using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using NocIfc.Application.Abstractions.Llm;

namespace NocIfc.Infrastructure.Integrations.Llm;

public sealed record LlmEndpointPolicy(bool AllowPrivateEndpoints);

public sealed class ProviderAwareLlmClient(
    HttpClient httpClient,
    LlmEndpointPolicy policy,
    ILlmRequestAdmissionGate admissionGate,
    ILogger<ProviderAwareLlmClient> logger,
    ILlmTokenCounter? tokenCounter = null)
    : ILlmConnectionTester, ILlmChatCompletionClient
{
    private const int MaxResponseBytes = 1_000_000;
    private const int MaxOutputContinuationRequests = 8;
    private const int MaxStitchedOutputCharacters = 4_000_000;
    private static readonly TimeSpan ModelTokenLimitsCacheDuration = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan ModelTokenLimitsRequestTimeout = TimeSpan.FromSeconds(2);
    private static readonly string[] InputTokenLimitNames =
    [
        "max_input_tokens", "input_token_limit", "max_prompt_tokens", "max_input_length", "max_prompt_length",
        "max_input",
    ];
    private static readonly string[] OutputTokenLimitNames =
    [
        "max_output_tokens", "output_token_limit", "max_completion_tokens", "max_new_tokens",
        "max_generation_tokens", "max_generate_tokens", "max_predict_tokens", "max_response_tokens",
        "max_output_length", "max_tokens",
    ];
    private static readonly string[] ContextTokenLimitNames =
    [
        "max_context_tokens", "max_context_length", "context_length", "max_model_len",
        "model_max_length", "max_sequence_length", "max_seq_len", "context_window",
        "context_window_size", "max_position_embeddings", "max_seq_length", "seq_length",
        "n_ctx", "n_ctx_train",
    ];
    private static readonly HashSet<string> LocalProviders =
        new(["ollama_openai", "ollama_native", "vllm"], StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, CachedTokenLimits> tokenLimitsCache = new(StringComparer.Ordinal);

    public async Task<LlmConnectionTestResult> TestAsync(
        LlmProviderSettings settings,
        CancellationToken cancellationToken)
    {
        var limits = await GetModelTokenLimitsAsync(settings, cancellationToken);
        var result = await CompleteAsync(
            settings,
            [
                new LlmChatMessage("system", "You are a helpful assistant."),
                new LlmChatMessage("user", "Reply with exactly: CONNECTION_OK"),
            ],
            0,
            20,
            TimeSpan.FromSeconds(30),
            cancellationToken);
        if (!result.Success)
        {
            return new LlmConnectionTestResult(false,
                result.Error ?? "Connection failed unexpectedly. Check the API server logs.");
        }
        var responseText = result.Content ?? "";
        return new LlmConnectionTestResult(true,
            $"Connection successful. Model limits: input ≤ {limits.MaxInputTokens:N0} tokens, output ≤ {limits.MaxOutputTokens:N0} tokens ({limits.Source}). "
            + $"Model response: {responseText[..Math.Min(240, responseText.Length)]}");
    }

    public async Task<LlmModelTokenLimits> GetModelTokenLimitsAsync(
        LlmProviderSettings settings,
        CancellationToken cancellationToken)
    {
        using var requestTimeout = new CancellationTokenSource(ModelTokenLimitsRequestTimeout);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken, requestTimeout.Token);
        try
        {
            return await ResolveModelTokenLimitsAsync(
                settings, endpointValidated: false, timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return LlmModelTokenLimits.Baseline;
        }
    }

    private async Task<LlmModelTokenLimits> ResolveModelTokenLimitsAsync(
        LlmProviderSettings settings,
        bool endpointValidated,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.Endpoint)
            || string.IsNullOrWhiteSpace(settings.ModelName)
            || !TryBuildChatUri(settings.Endpoint, settings.Provider, out var chatUri)
            || !TryBuildTokenLimitsUri(settings.Endpoint, settings.Provider, out var metadataUri))
        {
            return LlmModelTokenLimits.Baseline;
        }

        if (!endpointValidated
            && !await IsAllowedEndpointAsync(chatUri, settings.Provider, cancellationToken))
        {
            return LlmModelTokenLimits.Baseline;
        }

        var cacheKey = $"{settings.Provider}|{metadataUri.AbsoluteUri}|{settings.ModelName}";
        if (tokenLimitsCache.TryGetValue(cacheKey, out var cached)
            && cached.ExpiresAt > DateTimeOffset.UtcNow)
        {
            return cached.Limits;
        }

        var limits = await DiscoverModelTokenLimitsAsync(settings, metadataUri, cancellationToken);
        tokenLimitsCache[cacheKey] = new CachedTokenLimits(
            limits,
            DateTimeOffset.UtcNow.Add(ModelTokenLimitsCacheDuration));
        return limits;
    }

    private async Task<LlmModelTokenLimits> DiscoverModelTokenLimitsAsync(
        LlmProviderSettings settings,
        Uri metadataUri,
        CancellationToken cancellationToken)
    {
        using var requestTimeout = new CancellationTokenSource(ModelTokenLimitsRequestTimeout);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken, requestTimeout.Token);
        var isOllama = settings.Provider is "ollama_native" or "ollama_openai";
        using var request = new HttpRequestMessage(
            isOllama ? HttpMethod.Post : HttpMethod.Get,
            metadataUri);
        if (isOllama)
        {
            request.Content = JsonContent.Create(new { name = settings.ModelName, verbose = true });
        }
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrEmpty(settings.ApiKey))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", settings.ApiKey);
        }

        try
        {
            using var response = await httpClient.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!response.IsSuccessStatusCode)
            {
                return LlmModelTokenLimits.Baseline;
            }

            var responseBytes = await ReadBoundedResponseAsync(response, timeout.Token);
            if (responseBytes is null)
            {
                return LlmModelTokenLimits.Baseline;
            }

            using var document = JsonDocument.Parse(responseBytes);
            return ParseModelTokenLimits(document.RootElement, settings.ModelName);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return LlmModelTokenLimits.Baseline;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is HttpRequestException or JsonException or InvalidOperationException or UriFormatException)
        {
            return LlmModelTokenLimits.Baseline;
        }
        catch (Exception)
        {
            return LlmModelTokenLimits.Baseline;
        }
    }

    private static bool TryBuildTokenLimitsUri(string endpoint, string provider, out Uri uri)
    {
        uri = new Uri("about:blank");
        if (!TryBuildChatUri(endpoint, provider, out _)
            || !Uri.TryCreate(endpoint.Trim().TrimEnd('/'), UriKind.Absolute, out var parsed))
        {
            return false;
        }

        var path = parsed.AbsolutePath.TrimEnd('/');
        const string chatCompletionsSuffix = "/chat/completions";
        const string nativeChatSuffix = "/api/chat";
        if (path.EndsWith(chatCompletionsSuffix, StringComparison.Ordinal))
        {
            path = path[..^chatCompletionsSuffix.Length].TrimEnd('/');
        }

        var builder = new UriBuilder(parsed)
        {
            Query = "",
            Fragment = "",
        };
        if (provider is "ollama_native" or "ollama_openai")
        {
            if (path.EndsWith(nativeChatSuffix, StringComparison.Ordinal))
            {
                path = path[..^nativeChatSuffix.Length].TrimEnd('/');
            }
            if (path.EndsWith("/api", StringComparison.Ordinal))
            {
                path = path[..^"/api".Length].TrimEnd('/');
            }
            if (path.EndsWith("/v1", StringComparison.Ordinal))
            {
                path = path[..^"/v1".Length].TrimEnd('/');
            }
            builder.Path = $"{path}/api/show";
        }
        else
        {
            if (provider == "vllm" && !path.EndsWith("/v1", StringComparison.Ordinal))
            {
                path = $"{path}/v1";
            }
            builder.Path = $"{path}/models";
        }

        uri = builder.Uri;
        return true;
    }

    private static LlmModelTokenLimits ParseModelTokenLimits(JsonElement root, string modelName)
    {
        var modelMetadata = FindModelMetadata(root, modelName, out var modelCollectionWithoutMatch);
        if (modelCollectionWithoutMatch)
        {
            return LlmModelTokenLimits.Baseline;
        }

        var inputLimit = FindTokenLimit(modelMetadata, InputTokenLimitNames);
        var outputLimit = FindTokenLimit(modelMetadata, OutputTokenLimitNames);
        var contextLimit = FindTokenLimit(modelMetadata, ContextTokenLimitNames);
        if (inputLimit is null && outputLimit is null && contextLimit is null)
        {
            return LlmModelTokenLimits.Baseline;
        }

        var maxInput = inputLimit ?? contextLimit ?? LlmModelTokenLimits.BaselineMaxInputTokens;
        var maxOutput = outputLimit ?? contextLimit ?? LlmModelTokenLimits.BaselineMaxOutputTokens;
        if (contextLimit is { } maxContext)
        {
            maxInput = Math.Min(maxInput, maxContext);
            maxOutput = Math.Min(maxOutput, maxContext);
        }

        var source = "provider model metadata";
        if (outputLimit is null)
        {
            source += contextLimit is null
                ? " with baseline output fallback"
                : " with output bounded by the published context limit";
        }
        if (inputLimit is null)
        {
            source += "; baseline input fallback";
        }
        return new LlmModelTokenLimits(
            Math.Max(1, maxInput),
            Math.Max(1, maxOutput),
            contextLimit,
            source);
    }

    private static JsonElement FindModelMetadata(
        JsonElement root,
        string modelName,
        out bool modelCollectionWithoutMatch)
    {
        modelCollectionWithoutMatch = false;
        if (TryFindModelEntry(root, modelName, out var matchingEntry))
        {
            return matchingEntry;
        }

        if (root.ValueKind == JsonValueKind.Array
            || (root.ValueKind == JsonValueKind.Object
                && (HasArrayProperty(root, "data")
                    || HasArrayProperty(root, "models")
                    || HasArrayProperty(root, "items"))))
        {
            modelCollectionWithoutMatch = true;
        }
        return root;
    }

    private static bool TryFindModelEntry(JsonElement element, string modelName, out JsonElement matchingEntry)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                var propertyName = NormalizeLimitName(property.Name);
                if ((propertyName is "id" or "model" or "modelid" or "name" or "modelname")
                    && property.Value.ValueKind == JsonValueKind.String
                    && string.Equals(property.Value.GetString(), modelName, StringComparison.Ordinal))
                {
                    matchingEntry = element;
                    return true;
                }
            }

            foreach (var property in element.EnumerateObject())
            {
                if (TryFindModelEntry(property.Value, modelName, out matchingEntry))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (TryFindModelEntry(item, modelName, out matchingEntry))
                {
                    return true;
                }
            }
        }

        matchingEntry = default;
        return false;
    }

    private static bool HasArrayProperty(JsonElement element, string propertyName) =>
        element.ValueKind == JsonValueKind.Object
        && element.EnumerateObject().Any(property =>
            string.Equals(property.Name, propertyName, StringComparison.OrdinalIgnoreCase)
            && property.Value.ValueKind == JsonValueKind.Array);

    private static int? FindTokenLimit(JsonElement root, IReadOnlyList<string> candidateNames)
    {
        var candidateSet = candidateNames
            .Select(NormalizeLimitName)
            .ToHashSet(StringComparer.Ordinal);
        var discovered = new List<int>();
        Visit(root);
        return discovered.Count == 0 ? null : discovered.Min();

        void Visit(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                foreach (var property in element.EnumerateObject())
                {
                    var normalizedName = NormalizeLimitName(property.Name);
                    if (candidateSet.Any(candidate =>
                            normalizedName.Equals(candidate, StringComparison.Ordinal)
                            || property.Name.Contains('.')
                            && normalizedName.EndsWith(candidate, StringComparison.Ordinal))
                        && TryReadPositiveLimit(property.Value, out var value))
                    {
                        discovered.Add(value);
                    }
                    Visit(property.Value);
                }
            }
            else if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in element.EnumerateArray())
                {
                    Visit(item);
                }
            }
        }
    }

    private static bool TryReadPositiveLimit(JsonElement value, out int limit)
    {
        long parsed;
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out parsed)
            || value.ValueKind == JsonValueKind.String
            && long.TryParse(value.GetString(), out parsed))
        {
            if (parsed is > 0 and <= 1_000_000)
            {
                limit = (int)parsed;
                return true;
            }
        }

        limit = 0;
        return false;
    }

    private static string NormalizeLimitName(string value) =>
        new(value.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    private async Task<LlmChatCompletionResult> CompleteSingleAsync(
        Uri uri,
        LlmProviderSettings settings,
        IReadOnlyList<LlmChatMessage> messages,
        double temperature,
        int maxTokens,
        LlmModelTokenLimits limits,
        int estimatedInputTokens,
        InferenceTimeoutBudget timeoutBudget,
        CancellationToken cancellationToken)
    {
        var chatMessages = messages.Select(message => new { role = message.Role, content = message.Content }).ToArray();
        object payload = settings.Provider == "ollama_native"
            ? new
            {
                model = settings.ModelName,
                messages = chatMessages,
                stream = false,
                options = new
                {
                    temperature,
                    num_predict = maxTokens,
                    num_ctx = ComputeOllamaContextTokens(limits, estimatedInputTokens, maxTokens),
                },
            }
            : settings.Provider == "vllm" && settings.EnableThinking is { } enableThinking
                ? new
                {
                    model = settings.ModelName,
                    messages = chatMessages,
                    temperature,
                    max_tokens = maxTokens,
                    chat_template_kwargs = new { enable_thinking = enableThinking },
                }
                : new
                {
                    model = settings.ModelName,
                    messages = chatMessages,
                    temperature,
                    max_tokens = maxTokens,
                };

        using var request = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = JsonContent.Create(payload),
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrEmpty(settings.ApiKey))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", settings.ApiKey);
        }

        var requestTimer = Stopwatch.StartNew();
        var gateTimer = Stopwatch.StartNew();
        Stopwatch? inferenceTimer = null;
        var gateWaitMilliseconds = 0d;
        var succeeded = false;
        string? responseFinishReason = null;
        LlmTokenUsage? usage = null;
        try
        {
            await using var admission = await admissionGate.AcquireAsync(cancellationToken);
            gateTimer.Stop();
            gateWaitMilliseconds = gateTimer.Elapsed.TotalMilliseconds;

            var remainingTimeout = timeoutBudget.Remaining;
            if (remainingTimeout <= TimeSpan.Zero)
            {
                return new LlmChatCompletionResult(false, null,
                    $"Request timed out after {timeoutBudget.Timeout.TotalSeconds:g} seconds of provider inference time.");
            }

            using var requestTimeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            requestTimeoutSource.CancelAfter(remainingTimeout);
            inferenceTimer = Stopwatch.StartNew();
            using var response = await httpClient.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, requestTimeoutSource.Token);
            if (!response.IsSuccessStatusCode)
            {
                return new LlmChatCompletionResult(false, null,
                    $"The {settings.Provider} endpoint returned HTTP {(int)response.StatusCode}. Check the provider selection and API path.");
            }

            var responseBytes = await ReadBoundedResponseAsync(response, requestTimeoutSource.Token);
            if (responseBytes is null)
            {
                return new LlmChatCompletionResult(false, null, "The model endpoint response was too large.");
            }

            using var document = JsonDocument.Parse(responseBytes);
            usage = ReadTokenUsage(document.RootElement, settings.Provider);
            var content = ReadContent(document.RootElement, settings.Provider);
            var finishReason = ReadFinishReason(document.RootElement, settings.Provider);
            responseFinishReason = finishReason;
            if (string.IsNullOrWhiteSpace(content))
            {
                var detail = finishReason is null ? "" : $" (finish reason: {finishReason})";
                return new LlmChatCompletionResult(false, null,
                    $"The model endpoint returned an empty response{detail}.",
                    finishReason,
                    usage);
            }
            if (IsOutputTokenLimitFinishReason(finishReason))
            {
                return new LlmChatCompletionResult(false, content,
                    $"The {settings.Provider} endpoint stopped at its output-token limit before completing the response.",
                    finishReason,
                    usage);
            }

            succeeded = true;
            return new LlmChatCompletionResult(true, content, null, finishReason, usage);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return new LlmChatCompletionResult(false, null,
                $"Request timed out after {timeoutBudget.Timeout.TotalSeconds:g} seconds of provider inference time.");
        }
        catch (HttpRequestException)
        {
            return new LlmChatCompletionResult(false, null,
                "Could not connect to the model endpoint. Check its hostname, port, and reachability from the API container.");
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException)
        {
            return new LlmChatCompletionResult(false, null,
                $"The {settings.Provider} endpoint returned an unexpected chat response. Check that the selected API type matches the server.");
        }
        catch (Exception)
        {
            return new LlmChatCompletionResult(false, null, "Connection failed unexpectedly. Check the API server logs.");
        }
        finally
        {
            if (inferenceTimer is not null)
            {
                inferenceTimer.Stop();
                timeoutBudget.Record(inferenceTimer.Elapsed);
            }
            if (gateTimer.IsRunning) gateTimer.Stop();
            gateWaitMilliseconds = gateTimer.Elapsed.TotalMilliseconds;
            requestTimer.Stop();
            logger.LogInformation(
                "LLM request for {Provider}/{Model} finished. Success={Success}, EstimatedPromptTokens={EstimatedPromptTokens}, PromptTokens={PromptTokens}, CompletionTokens={CompletionTokens}, TotalTokens={TotalTokens}, ReasoningTokens={ReasoningTokens}, CachedPromptTokens={CachedPromptTokens}, QueueWaitMs={QueueWaitMs}, DurationMs={DurationMs}, FinishReason={FinishReason}",
                settings.Provider,
                settings.ModelName,
                succeeded,
                estimatedInputTokens,
                usage?.PromptTokens,
                usage?.CompletionTokens,
                usage?.TotalTokens,
                usage?.ReasoningTokens,
                usage?.CachedPromptTokens,
                gateWaitMilliseconds,
                requestTimer.Elapsed.TotalMilliseconds,
                responseFinishReason);
        }
    }

    private static bool TryResolveOutputBudget(
        int estimatedInputTokens,
        int requestedMaxTokens,
        LlmModelTokenLimits limits,
        out int maxTokens,
        out string error)
    {
        var maxInput = Math.Max(1, limits.MaxInputTokens);
        if (estimatedInputTokens > maxInput)
        {
            maxTokens = 0;
            error = $"The prompt is estimated at {estimatedInputTokens:N0} tokens, above the model's {maxInput:N0}-token input limit. The request was not sent; split or reduce the input.";
            return false;
        }

        maxTokens = limits.ClampOutputBudget(requestedMaxTokens);
        if (limits.MaxContextTokens is { } maxContext)
        {
            var safetyReserve = LlmModelTokenLimits.ContextSafetyReserveTokens(maxContext);
            maxTokens = Math.Min(maxTokens, maxContext - estimatedInputTokens - safetyReserve);
        }
        if (maxTokens < 1)
        {
            error = "The prompt leaves no safe output-token budget within the model's context limit. Reduce or split the input.";
            return false;
        }

        error = "";
        return true;
    }

    private static int ComputeOllamaContextTokens(
        LlmModelTokenLimits limits,
        int estimatedInputTokens,
        int outputTokens)
    {
        var maximumContext = limits.MaxContextTokens
            ?? (int)Math.Min(
                1_000_000L,
                (long)Math.Max(1, limits.MaxInputTokens)
                + limits.MaximumOutputBudget);
        var reserve = Math.Max(128, estimatedInputTokens / 10);
        var needed = (long)estimatedInputTokens + outputTokens + reserve;
        return (int)Math.Clamp(
            Math.Max(2_048L, needed),
            Math.Min(2_048, maximumContext),
            Math.Max(1, maximumContext));
    }

    private static IReadOnlyList<LlmChatMessage> BuildContinuationMessages(
        IReadOnlyList<LlmChatMessage> originalMessages,
        string stitchedContent)
    {
        var messages = new List<LlmChatMessage>(originalMessages.Count + 2);
        messages.AddRange(originalMessages);
        messages.Add(new LlmChatMessage("assistant", stitchedContent));
        messages.Add(new LlmChatMessage(
            "user",
            "The previous response stopped only because its output-token allowance was reached. "
            + "Continue from the exact point where it stopped. Do not repeat, summarize, restate, "
            + "or add an opening; output only the remaining text and preserve the original format."));
        return messages;
    }

    private static string RemoveRepeatedContinuation(string stitchedContent, string continuation)
    {
        var leadingWhitespaceLength = continuation.Length - continuation.TrimStart().Length;
        var continuationWithoutLeadingWhitespace = continuation[leadingWhitespaceLength..];
        if (continuationWithoutLeadingWhitespace.StartsWith(stitchedContent, StringComparison.Ordinal))
        {
            return continuation[..leadingWhitespaceLength]
                + continuationWithoutLeadingWhitespace[stitchedContent.Length..];
        }

        var maxOverlap = Math.Min(
            Math.Min(stitchedContent.Length, continuationWithoutLeadingWhitespace.Length),
            2_048);
        for (var overlap = maxOverlap; overlap >= 8; overlap--)
        {
            if (stitchedContent.AsSpan(stitchedContent.Length - overlap, overlap)
                .SequenceEqual(continuationWithoutLeadingWhitespace.AsSpan(0, overlap)))
            {
                return continuation[..leadingWhitespaceLength]
                    + continuationWithoutLeadingWhitespace[overlap..];
            }
        }

        return continuation;
    }

    private static LlmChatCompletionResult Incomplete(
        string stitchedContent,
        string error,
        string? finishReason,
        LlmTokenUsage? usage = null) =>
        new(
            false,
            string.IsNullOrWhiteSpace(stitchedContent) ? null : stitchedContent.Trim(),
            error,
            finishReason,
            usage);

    private sealed record CachedTokenLimits(LlmModelTokenLimits Limits, DateTimeOffset ExpiresAt);

    private sealed class InferenceTimeoutBudget(TimeSpan timeout)
    {
        private TimeSpan _elapsed;

        public TimeSpan Timeout => timeout;

        public TimeSpan Remaining => timeout - _elapsed;

        public void Record(TimeSpan elapsed) => _elapsed += elapsed;
    }

    public async Task<LlmChatCompletionResult> CompleteAsync(
        LlmProviderSettings settings,
        IReadOnlyList<LlmChatMessage> messages,
        double temperature,
        int maxTokens,
        TimeSpan requestTimeout,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.Endpoint))
        {
            return new LlmChatCompletionResult(false, null, "Endpoint URL is required.");
        }
        if (string.IsNullOrWhiteSpace(settings.ModelName))
        {
            return new LlmChatCompletionResult(false, null, "Model name is required.");
        }
        if (messages.Count == 0 || maxTokens < 1 || requestTimeout <= TimeSpan.Zero)
        {
            return new LlmChatCompletionResult(false, null, "Invalid model request settings.");
        }
        if (!TryBuildChatUri(settings.Endpoint, settings.Provider, out var uri))
        {
            return new LlmChatCompletionResult(false, null,
                "Endpoint is not allowed. Use a valid HTTP(S) URL; local/private endpoints require an explicit local provider or ALLOW_PRIVATE_LLM_ENDPOINTS.");
        }

        var stitched = new StringBuilder();
        var timeoutBudget = new InferenceTimeoutBudget(requestTimeout);
        LlmTokenUsage? totalUsage = null;
        string? outputLimitReason = null;
        try
        {
            if (!await IsAllowedEndpointAsync(uri, settings.Provider, cancellationToken))
            {
                return new LlmChatCompletionResult(false, null,
                    "Endpoint is not allowed. Use a valid HTTP(S) URL; local/private endpoints require an explicit local provider or ALLOW_PRIVATE_LLM_ENDPOINTS.");
            }

            var limits = await ResolveModelTokenLimitsAsync(settings, endpointValidated: true, cancellationToken);
            IReadOnlyList<LlmChatMessage> requestMessages = messages;
            for (var continuation = 0; ; continuation++)
            {
                var estimatedInputTokens = LlmPromptTokenEstimator.EstimatePromptTokens(
                    requestMessages, tokenCounter, settings.ModelName);
                if (!TryResolveOutputBudget(
                        estimatedInputTokens, maxTokens, limits, out var requestMaxTokens, out var budgetError))
                {
                    return Incomplete(
                        stitched.ToString(),
                        outputLimitReason is null ? budgetError : $"The response was truncated and could not be continued. {budgetError}",
                        outputLimitReason,
                        totalUsage);
                }

                var response = await CompleteSingleAsync(
                    uri,
                    settings,
                    requestMessages,
                    temperature,
                    requestMaxTokens,
                    limits,
                    estimatedInputTokens,
                    timeoutBudget,
                    cancellationToken);
                totalUsage = LlmTokenUsage.Combine(totalUsage, response.Usage);

                var responseContent = response.Content ?? "";
                if (continuation > 0 && responseContent.Length > 0)
                {
                    responseContent = RemoveRepeatedContinuation(stitched.ToString(), responseContent);
                    if (string.IsNullOrWhiteSpace(responseContent))
                    {
                        return Incomplete(
                            stitched.ToString(),
                            "The model reached its output-token limit and the continuation produced no new text.",
                            outputLimitReason ?? response.FinishReason,
                            totalUsage);
                    }
                }

                if (responseContent.Length > 0)
                {
                    if (stitched.Length + responseContent.Length > MaxStitchedOutputCharacters)
                    {
                        return Incomplete(
                            stitched.ToString(),
                            $"The stitched model response exceeded the {MaxStitchedOutputCharacters:N0}-character safety limit.",
                            outputLimitReason ?? response.FinishReason,
                            totalUsage);
                    }
                    stitched.Append(responseContent);
                }

                if (response.Success)
                {
                    return new LlmChatCompletionResult(
                        true,
                        stitched.ToString().Trim(),
                        null,
                        response.FinishReason,
                        totalUsage);
                }

                if (!IsOutputTokenLimitFinishReason(response.FinishReason)
                    || string.IsNullOrWhiteSpace(response.Content))
                {
                    var error = outputLimitReason is null
                        ? response.Error ?? "The model endpoint returned an empty response."
                        : $"The response was truncated and continuation failed. {response.Error ?? "The model endpoint returned an empty response."}";
                    return Incomplete(stitched.ToString(), error, outputLimitReason ?? response.FinishReason, totalUsage);
                }

                outputLimitReason ??= response.FinishReason;
                if (continuation >= MaxOutputContinuationRequests)
                {
                    return Incomplete(
                        stitched.ToString(),
                        $"The model response remained incomplete after {MaxOutputContinuationRequests} continuation segments.",
                        outputLimitReason,
                        totalUsage);
                }

                requestMessages = BuildContinuationMessages(messages, stitched.ToString());
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return Incomplete(
                stitched.ToString(),
                $"Request timed out after {requestTimeout.TotalSeconds:g} seconds.",
                outputLimitReason,
                totalUsage);
        }
        catch (HttpRequestException)
        {
            return Incomplete(
                stitched.ToString(),
                "Could not connect to the model endpoint. Check its hostname, port, and reachability from the API container.",
                outputLimitReason,
                totalUsage);
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException)
        {
            return Incomplete(
                stitched.ToString(),
                $"The {settings.Provider} endpoint returned an unexpected chat response. Check that the selected API type matches the server.",
                outputLimitReason,
                totalUsage);
        }
        catch (Exception)
        {
            return Incomplete(
                stitched.ToString(),
                "Connection failed unexpectedly. Check the API server logs.",
                outputLimitReason,
                totalUsage);
        }
    }

    private async Task<bool> IsAllowedEndpointAsync(Uri uri, string provider, CancellationToken cancellationToken)
    {
        if (policy.AllowPrivateEndpoints)
        {
            return true;
        }

        IPAddress[] addresses;
        try
        {
            addresses = await Dns.GetHostAddressesAsync(uri.DnsSafeHost, cancellationToken);
        }
        catch (Exception exception) when (exception is SocketException or ArgumentException)
        {
            return false;
        }
        if (addresses.Length == 0)
        {
            return false;
        }

        var allowsPrivate = LocalProviders.Contains(provider);
        return addresses.All(address => !IsReservedOrUnsafe(address)
            && (allowsPrivate || !IsPrivateOrLoopback(address)));
    }

    private static bool TryBuildChatUri(string endpoint, string provider, out Uri uri)
    {
        uri = new Uri("about:blank");
        if (provider is not ("openai_compatible" or "ollama_openai" or "ollama_native" or "vllm"))
        {
            return false;
        }
        var baseUrl = (endpoint ?? "").Trim().TrimEnd('/');
        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var parsed)
            || parsed.Scheme is not ("http" or "https")
            || string.IsNullOrEmpty(parsed.Host)
            || parsed.UserInfo.Length > 0
            || parsed.Query.Length > 0
            || parsed.Fragment.Length > 0)
        {
            return false;
        }

        string target;
        if (provider == "ollama_native")
        {
            if (baseUrl.EndsWith("/api/chat", StringComparison.Ordinal))
            {
                target = baseUrl;
            }
            else if (baseUrl.EndsWith("/api", StringComparison.Ordinal))
            {
                target = $"{baseUrl}/chat";
            }
            else
            {
                var nativeBase = baseUrl.EndsWith("/v1", StringComparison.Ordinal)
                    ? baseUrl[..^3].TrimEnd('/')
                    : baseUrl;
                target = $"{nativeBase}/api/chat";
            }
        }
        else if (baseUrl.EndsWith("/chat/completions", StringComparison.Ordinal))
        {
            target = baseUrl;
        }
        else
        {
            var isLocalOpenAiProvider = provider is "ollama_openai" or "vllm";
            var apiBase = isLocalOpenAiProvider
                && !baseUrl.EndsWith("/v1", StringComparison.Ordinal)
                    ? $"{baseUrl}/v1"
                    : baseUrl;
            target = $"{apiBase}/chat/completions";
        }
        if (!Uri.TryCreate(target, UriKind.Absolute, out var built) || built is null)
        {
            return false;
        }
        uri = built;
        return true;
    }

    private static bool IsReservedOrUnsafe(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            return IsReservedOrUnsafe(address.MapToIPv4());
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var bytes = address.GetAddressBytes();
            var documentation = bytes[0] == 0x20 && bytes[1] == 0x01
                && bytes[2] == 0x0d && bytes[3] == 0xb8;
            return address.IsIPv6LinkLocal
                || address.IsIPv6Multicast
                || address.IsIPv6SiteLocal
                || address.Equals(IPAddress.IPv6Any)
                || documentation;
        }

        var ipv4 = address.GetAddressBytes();
        var first = ipv4[0];
        var second = ipv4[1];
        var third = ipv4[2];
        return first == 0
            || first == 169 && second == 254
            || first >= 224
            || first == 100 && second is >= 64 and <= 127
            || first == 192 && second == 0
            || first == 192 && second == 88 && third == 99
            || first == 198 && second is 18 or 19
            || first == 198 && second == 51 && third == 100
            || first == 203 && second == 0 && third == 113;
    }

    private static bool IsPrivateOrLoopback(IPAddress address)
    {
        if (IPAddress.IsLoopback(address))
        {
            return true;
        }
        if (address.IsIPv4MappedToIPv6)
        {
            return IsPrivateOrLoopback(address.MapToIPv4());
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var bytes = address.GetAddressBytes();
            return (bytes[0] & 0xfe) == 0xfc;
        }
        var octets = address.GetAddressBytes();
        return octets[0] == 10
            || octets[0] == 172 && octets[1] is >= 16 and <= 31
            || octets[0] == 192 && octets[1] == 168;
    }

    private static string? ReadContent(JsonElement root, string provider)
    {
        if (provider == "ollama_native")
        {
            return root.GetProperty("message").GetProperty("content").GetString();
        }
        return root.GetProperty("choices")[0].GetProperty("message").GetProperty("content").GetString();
    }

    private static string? ReadFinishReason(JsonElement root, string provider)
    {
        JsonElement value;
        if (provider == "ollama_native")
        {
            if (!root.TryGetProperty("done_reason", out value) || value.ValueKind != JsonValueKind.String)
            {
                return null;
            }
        }
        else if (!root.TryGetProperty("choices", out var choices)
            || choices.ValueKind != JsonValueKind.Array
            || choices.GetArrayLength() == 0
            || !choices[0].TryGetProperty("finish_reason", out value)
            || value.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        var reason = value.GetString();
        if (string.IsNullOrWhiteSpace(reason)) return null;
        var sanitized = new string(reason.Where(character =>
            char.IsLetterOrDigit(character) || character is '_' or '-').Take(40).ToArray());
        return sanitized.Length == 0 ? null : sanitized;
    }

    private static LlmTokenUsage? ReadTokenUsage(JsonElement root, string provider)
    {
        if (provider == "ollama_native")
        {
            var nativePromptTokens = ReadTokenCount(root, "prompt_eval_count");
            var nativeCompletionTokens = ReadTokenCount(root, "eval_count");
            return nativePromptTokens is null && nativeCompletionTokens is null
                ? null
                : new LlmTokenUsage(
                    nativePromptTokens,
                    nativeCompletionTokens,
                    SumTokenCounts(nativePromptTokens, nativeCompletionTokens),
                    null,
                    null);
        }

        if (!root.TryGetProperty("usage", out var usage) || usage.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var promptTokens = ReadTokenCount(usage, "prompt_tokens");
        var completionTokens = ReadTokenCount(usage, "completion_tokens");
        var totalTokens = ReadTokenCount(usage, "total_tokens")
            ?? SumTokenCounts(promptTokens, completionTokens);
        var reasoningTokens = ReadTokenCount(usage, "reasoning_tokens");
        if (reasoningTokens is null
            && usage.TryGetProperty("completion_tokens_details", out var completionDetails)
            && completionDetails.ValueKind == JsonValueKind.Object)
        {
            reasoningTokens = ReadTokenCount(completionDetails, "reasoning_tokens");
        }
        if (reasoningTokens is null
            && usage.TryGetProperty("output_tokens_details", out var outputDetails)
            && outputDetails.ValueKind == JsonValueKind.Object)
        {
            reasoningTokens = ReadTokenCount(outputDetails, "reasoning_tokens");
        }

        int? cachedPromptTokens = null;
        if (usage.TryGetProperty("prompt_tokens_details", out var promptDetails)
            && promptDetails.ValueKind == JsonValueKind.Object)
        {
            cachedPromptTokens = ReadTokenCount(promptDetails, "cached_tokens");
        }
        if (cachedPromptTokens is null
            && usage.TryGetProperty("input_tokens_details", out var inputDetails)
            && inputDetails.ValueKind == JsonValueKind.Object)
        {
            cachedPromptTokens = ReadTokenCount(inputDetails, "cached_tokens");
        }

        return promptTokens is null
            && completionTokens is null
            && totalTokens is null
            && reasoningTokens is null
            && cachedPromptTokens is null
            ? null
            : new LlmTokenUsage(
                promptTokens,
                completionTokens,
                totalTokens,
                reasoningTokens,
                cachedPromptTokens);
    }

    private static long? SumTokenCounts(int? first, int? second) =>
        first is null && second is null ? null : (long)(first ?? 0) + (second ?? 0);

    private static int? ReadTokenCount(JsonElement parent, string propertyName) =>
        parent.TryGetProperty(propertyName, out var value)
        && value.ValueKind == JsonValueKind.Number
        && value.TryGetInt32(out var count)
        && count >= 0
            ? count
            : null;

    private static bool IsOutputTokenLimitFinishReason(string? reason) =>
        string.Equals(reason, "length", StringComparison.OrdinalIgnoreCase)
        || string.Equals(reason, "max_tokens", StringComparison.OrdinalIgnoreCase)
        || string.Equals(reason, "max_output_tokens", StringComparison.OrdinalIgnoreCase)
        || string.Equals(reason, "max_completion_tokens", StringComparison.OrdinalIgnoreCase)
        || string.Equals(reason, "max_new_tokens", StringComparison.OrdinalIgnoreCase)
        || string.Equals(reason, "max_length", StringComparison.OrdinalIgnoreCase)
        || string.Equals(reason, "token_limit", StringComparison.OrdinalIgnoreCase)
        || string.Equals(reason, "token_limit_reached", StringComparison.OrdinalIgnoreCase)
        || string.Equals(reason, "output_limit", StringComparison.OrdinalIgnoreCase)
        || string.Equals(reason, "output_limit_reached", StringComparison.OrdinalIgnoreCase);

    private static async Task<byte[]?> ReadBoundedResponseAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength is > MaxResponseBytes)
        {
            return null;
        }
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, cancellationToken);
            if (read == 0)
            {
                break;
            }
            if (buffer.Length + read > MaxResponseBytes)
            {
                return null;
            }
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }
}
