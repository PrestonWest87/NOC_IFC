using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Infrastructure.Integrations.Llm;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class ProviderAwareLlmTokenBudgetTests
{
    [Fact]
    public async Task DiscoversModelLimitsAndKeepsSmallerPerCallOutputBudgets()
    {
        var requestedBudgets = new List<int>();
        string? metadataPath = null;
        var client = Client(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                metadataPath = request.RequestUri?.AbsolutePath;
                return JsonResponse(
                    """{"data":[{"id":"model-x","max_input_tokens":12000,"max_output_tokens":768}]}""");
            }

            using var payload = JsonDocument.Parse(
                await request.Content!.ReadAsStringAsync(cancellationToken));
            requestedBudgets.Add(payload.RootElement.GetProperty("max_tokens").GetInt32());
            return JsonResponse(
                """{"choices":[{"message":{"content":"complete"},"finish_reason":"stop"}]}""");
        });
        var settings = OpenAiSettings();

        var limits = await client.GetModelTokenLimitsAsync(settings, CancellationToken.None);
        var first = await CompleteAsync(client, settings, 256);
        var second = await CompleteAsync(client, settings, 4096);

        Assert.Equal(12_000, limits.MaxInputTokens);
        Assert.Equal(768, limits.MaxOutputTokens);
        Assert.Contains("provider model metadata", limits.Source, StringComparison.Ordinal);
        Assert.Equal("/v1/models", metadataPath);
        Assert.True(first.Success);
        Assert.True(second.Success);
        Assert.Equal(new[] { 256, 768 }, requestedBudgets);
    }

    [Fact]
    public async Task ContinuesAndStitchesAResponseWhenProviderReportsOutputLimit()
    {
        var chatCalls = 0;
        var requestedBudgets = new List<int>();
        var client = Client(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return JsonResponse(
                    """{"data":[{"id":"model-x","max_input_tokens":20000,"max_output_tokens":3}]}""");
            }

            using var payload = JsonDocument.Parse(
                await request.Content!.ReadAsStringAsync(cancellationToken));
            requestedBudgets.Add(payload.RootElement.GetProperty("max_tokens").GetInt32());
            chatCalls++;
            if (chatCalls == 1)
            {
                return JsonResponse(
                    """{"choices":[{"message":{"content":"First segment"},"finish_reason":"max_new_tokens"}]}""");
            }

            var messages = payload.RootElement.GetProperty("messages");
            Assert.Contains(messages.EnumerateArray(), message =>
                message.GetProperty("role").GetString() == "assistant"
                && message.GetProperty("content").GetString() == "First segment");
            return JsonResponse(
                """{"choices":[{"message":{"content":" and continuation."},"finish_reason":"stop"}]}""");
        });

        var result = await CompleteAsync(client, OpenAiSettings(), 4096);

        Assert.True(result.Success);
        Assert.Equal("First segment and continuation.", result.Content);
        Assert.Equal(2, chatCalls);
        Assert.Equal(new[] { 3, 3 }, requestedBudgets);
    }

    [Fact]
    public async Task RefusesAnInputThatExceedsTheDiscoveredLimitBeforeSendingChat()
    {
        var chatCalls = 0;
        var client = Client((request, _) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return Task.FromResult(JsonResponse(
                    """{"data":[{"id":"model-x","max_input_tokens":64,"max_output_tokens":16}]}"""));
            }

            chatCalls++;
            return Task.FromResult(JsonResponse(
                """{"choices":[{"message":{"content":"should not be called"},"finish_reason":"stop"}]}"""));
        });
        var settings = OpenAiSettings();

        var result = await client.CompleteAsync(
            settings,
            [new LlmChatMessage("user", string.Join(' ', Enumerable.Repeat("oversized-input", 100)))],
            0.2,
            64,
            TimeSpan.FromMinutes(1),
            CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("input limit", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, chatCalls);
    }

    [Fact]
    public async Task ReservesOutputWithinADiscoveredSharedContextWindow()
    {
        int? requestedOutput = null;
        var client = Client(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return JsonResponse(
                    """{"data":[{"id":"model-x","context_length":1024}]}""");
            }

            using var payload = JsonDocument.Parse(
                await request.Content!.ReadAsStringAsync(cancellationToken));
            requestedOutput = payload.RootElement.GetProperty("max_tokens").GetInt32();
            return JsonResponse(
                """{"choices":[{"message":{"content":"complete"},"finish_reason":"stop"}]}""");
        });

        var result = await CompleteAsync(client, OpenAiSettings(), 4096);

        Assert.True(result.Success);
        Assert.True(requestedOutput is > 0 and < 1024);
    }

    [Fact]
    public async Task UsesKnownBaselineWhenProviderDoesNotPublishTokenLimits()
    {
        var client = Client((request, _) => Task.FromResult(JsonResponse(
            """{"data":[{"id":"model-x","object":"model"}]}""")));

        var limits = await client.GetModelTokenLimitsAsync(OpenAiSettings(), CancellationToken.None);

        Assert.Equal(LlmModelTokenLimits.BaselineMaxInputTokens, limits.MaxInputTokens);
        Assert.Equal(LlmModelTokenLimits.BaselineMaxOutputTokens, limits.MaxOutputTokens);
        Assert.Equal("baseline fallback", limits.Source);
    }

    [Fact]
    public async Task UsesTheFullProviderAdvertisedOutputLimitWithoutAnApplicationCeiling()
    {
        int? requestedOutput = null;
        var client = Client(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return JsonResponse(
                    """{"data":[{"id":"model-x","max_input_tokens":50000,"max_output_tokens":32768}]}""");
            }

            using var payload = JsonDocument.Parse(
                await request.Content!.ReadAsStringAsync(cancellationToken));
            requestedOutput = payload.RootElement.GetProperty("max_tokens").GetInt32();
            return JsonResponse(
                """{"choices":[{"message":{"content":"complete"},"finish_reason":"stop"}]}""");
        });

        var result = await CompleteAsync(client, OpenAiSettings(), 32_768);
        var limits = await client.GetModelTokenLimitsAsync(OpenAiSettings(), CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(32_768, requestedOutput);
        Assert.Equal(32_768, limits.MaxOutputTokens);
        Assert.Equal(32_768, limits.ClampOutputBudget(32_768));
    }

    [Fact]
    public async Task UsesPublishedContextAsTheOutputMaximumWhenNoSeparateOutputLimitIsReported()
    {
        int? requestedOutput = null;
        var client = Client(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return JsonResponse("""{"data":[{"id":"model-x","context_length":32768}]}""");
            }

            using var payload = JsonDocument.Parse(
                await request.Content!.ReadAsStringAsync(cancellationToken));
            requestedOutput = payload.RootElement.GetProperty("max_tokens").GetInt32();
            return JsonResponse(
                """{"choices":[{"message":{"content":"complete"},"finish_reason":"stop"}]}""");
        });

        var limits = await client.GetModelTokenLimitsAsync(OpenAiSettings(), CancellationToken.None);
        var result = await CompleteAsync(client, OpenAiSettings(), 65_536);

        Assert.True(result.Success);
        Assert.Equal(32_768, limits.MaximumOutputBudget);
        Assert.True(requestedOutput is > 16_384 and < 32_768);
    }

    [Fact]
    public void InputBudgetReservesTheSelectedOutputAndContextSafetyMargin()
    {
        var limits = new LlmModelTokenLimits(
            32_768,
            8_192,
            32_768,
            "provider model metadata");

        var inputBudget = limits.ClampInputBudget(128_000, reservedOutputTokens: 4_096);

        Assert.Equal(
            32_768 - 4_096 - LlmModelTokenLimits.ContextSafetyReserveTokens(32_768),
            inputBudget);
    }

    [Fact]
    public void InputBudgetForFullOutputLeavesAUsableShareOfTheContextForPromptEvidence()
    {
        var limits = new LlmModelTokenLimits(
            32_768,
            64_000,
            32_768,
            "provider model metadata");

        var inputBudget = limits.ClampInputBudgetForOutput(128_000);

        Assert.Equal(
            32_768
                - (32_768 - LlmModelTokenLimits.ContextSafetyReserveTokens(32_768)) / 2
                - LlmModelTokenLimits.ContextSafetyReserveTokens(32_768),
            inputBudget);
    }

    [Fact]
    public async Task DiscoversOllamaContextAndSetsOnlyThePerCallContextItNeeds()
    {
        int? contextTokens = null;
        int? outputTokens = null;
        var metadataWasPost = false;
        string? requestedModel = null;
        var client = Client(async (request, cancellationToken) =>
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/api/show", StringComparison.Ordinal))
            {
                metadataWasPost = request.Method == HttpMethod.Post;
                using var metadataRequest = JsonDocument.Parse(
                    await request.Content!.ReadAsStringAsync(cancellationToken));
                requestedModel = metadataRequest.RootElement.GetProperty("name").GetString();
                return JsonResponse(
                    """{"model_info":{"qwen3.context_length":32768},"max_output_tokens":2048}""");
            }

            using var payload = JsonDocument.Parse(
                await request.Content!.ReadAsStringAsync(cancellationToken));
            var options = payload.RootElement.GetProperty("options");
            contextTokens = options.GetProperty("num_ctx").GetInt32();
            outputTokens = options.GetProperty("num_predict").GetInt32();
            return JsonResponse(
                """{"message":{"content":"ready"},"done_reason":"stop","prompt_eval_count":17,"eval_count":4}""");
        });
        var settings = new LlmProviderSettings(
            "ollama_native", "http://127.0.0.1:11434", "", "qwen3:8b");

        var result = await client.CompleteAsync(
            settings,
            [new LlmChatMessage("user", "Summarize this short operational update.")],
            0.2,
            1024,
            TimeSpan.FromMinutes(1),
            CancellationToken.None);

        Assert.True(result.Success);
        Assert.True(metadataWasPost);
        Assert.Equal("qwen3:8b", requestedModel);
        Assert.Equal(1024, outputTokens);
        Assert.True(contextTokens is > 0 and < 32_768);
        Assert.Equal(new LlmTokenUsage(17, 4, 21, null, null), result.Usage);
    }

    [Fact]
    public async Task AdmissionQueueDoesNotConsumeInferenceTimeoutButProviderCallStillTimesOut()
    {
        static HttpResponseMessage Metadata() =>
            JsonResponse("""{"data":[{"id":"model-x","max_input_tokens":32768,"max_output_tokens":8192}]}""");
        static HttpResponseMessage Complete() =>
            JsonResponse("""{"choices":[{"message":{"content":"Mapped evidence."},"finish_reason":"stop"}]}""");

        var admissionGate = new BlockingAdmissionGate();
        var queuedClient = Client(
            (request, _) => Task.FromResult(request.Method == HttpMethod.Get ? Metadata() : Complete()),
            admissionGate: admissionGate);
        var queuedRequest = CompleteAsync(
            queuedClient,
            OpenAiSettings(),
            128,
            TimeSpan.FromMilliseconds(200));

        await admissionGate.AcquireStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(TimeSpan.FromMilliseconds(250));
        admissionGate.Release();
        var queuedResult = await queuedRequest;

        Assert.True(queuedResult.Success, queuedResult.Error);

        var slowClient = Client(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Get) return Metadata();
            await Task.Delay(TimeSpan.FromMilliseconds(300), cancellationToken);
            return Complete();
        });
        var slowResult = await CompleteAsync(
            slowClient,
            OpenAiSettings(),
            128,
            TimeSpan.FromMilliseconds(100));

        Assert.False(slowResult.Success);
        Assert.Contains("provider inference time", slowResult.Error ?? "", StringComparison.Ordinal);

        var continuationCalls = 0;
        var continuationClient = Client(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Get) return Metadata();
            var callNumber = ++continuationCalls;
            await Task.Delay(TimeSpan.FromMilliseconds(300), cancellationToken);
            return callNumber == 1
                ? JsonResponse("""{"choices":[{"message":{"content":"First segment."},"finish_reason":"length"}]}""")
                : Complete();
        });
        var continuationResult = await CompleteAsync(
            continuationClient,
            OpenAiSettings(),
            128,
            TimeSpan.FromMilliseconds(500));

        Assert.False(continuationResult.Success);
        Assert.Equal(2, continuationCalls);
        Assert.Contains("provider inference time", continuationResult.Error ?? "", StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SendsQwenThinkingControlOnlyWhenConfiguredForVllm(bool expectedThinking)
    {
        bool? requestedThinking = null;
        var logger = new CapturingLogger<ProviderAwareLlmClient>();
        var client = Client(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return JsonResponse("""{"data":[{"id":"Qwen3.8-27B","max_input_tokens":32768,"max_output_tokens":8192}]}""");
            }

            using var payload = JsonDocument.Parse(
                await request.Content!.ReadAsStringAsync(cancellationToken));
            requestedThinking = payload.RootElement
                .GetProperty("chat_template_kwargs")
                .GetProperty("enable_thinking")
                .GetBoolean();
            return JsonResponse(
                """{"choices":[{"message":{"content":"Mapped evidence."},"finish_reason":"stop"}],"usage":{"prompt_tokens":42,"completion_tokens":9,"total_tokens":51,"prompt_tokens_details":{"cached_tokens":12},"completion_tokens_details":{"reasoning_tokens":3}}}""");
        }, logger);
        var settings = new LlmProviderSettings(
            "vllm", "http://127.0.0.1:8000", "", "Qwen3.8-27B", EnableThinking: expectedThinking);

        var result = await CompleteAsync(client, settings, 128);

        Assert.True(result.Success);
        Assert.Equal(expectedThinking, requestedThinking);
        Assert.Equal(new LlmTokenUsage(42, 9, 51, 3, 12), result.Usage);
        var usageLog = Assert.Single(logger.Messages);
        Assert.Contains("PromptTokens=42", usageLog, StringComparison.Ordinal);
        Assert.Contains("CompletionTokens=9", usageLog, StringComparison.Ordinal);
        Assert.Contains("CachedPromptTokens=12", usageLog, StringComparison.Ordinal);
        Assert.DoesNotContain("Mapped evidence.", usageLog, StringComparison.Ordinal);
    }

    private static ProviderAwareLlmClient Client(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler,
        ILogger<ProviderAwareLlmClient>? logger = null,
        ILlmRequestAdmissionGate? admissionGate = null) =>
        new(
            new HttpClient(new StubHandler(handler)),
            new LlmEndpointPolicy(AllowPrivateEndpoints: true),
            admissionGate ?? new ImmediateLlmRequestAdmissionGate(),
            logger ?? NullLogger<ProviderAwareLlmClient>.Instance);

    private sealed class BlockingAdmissionGate : ILlmRequestAdmissionGate
    {
        private readonly TaskCompletionSource _release =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource AcquireStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask<IAsyncDisposable> AcquireAsync(CancellationToken cancellationToken)
        {
            AcquireStarted.TrySetResult();
            await _release.Task.WaitAsync(cancellationToken);
            return new ImmediateLease();
        }

        public void Release() => _release.TrySetResult();

        private sealed class ImmediateLease : IAsyncDisposable
        {
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            Messages.Add(formatter(state, exception));
    }

    private static LlmProviderSettings OpenAiSettings() =>
        new("openai_compatible", "http://127.0.0.1:8000/v1", "", "model-x");

    private static Task<LlmChatCompletionResult> CompleteAsync(
        ProviderAwareLlmClient client,
        LlmProviderSettings settings,
        int maxTokens,
        TimeSpan? requestTimeout = null) =>
        client.CompleteAsync(
            settings,
            [new LlmChatMessage("user", "Write a concise operational summary.")],
            0.2,
            maxTokens,
            requestTimeout ?? TimeSpan.FromMinutes(1),
            CancellationToken.None);

    private static HttpResponseMessage JsonResponse(string json) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };

    private sealed class StubHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            handler(request, cancellationToken);
    }
}
