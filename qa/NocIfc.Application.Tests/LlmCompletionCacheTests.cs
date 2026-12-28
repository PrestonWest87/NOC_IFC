using System.Net;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Application.Abstractions.Llm;
using NocIfc.Infrastructure.Integrations.Llm;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class LlmCompletionCacheTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("noc-ifc-llm-cache-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public void FingerprintBindsProviderEndpointModelSecretPromptAndGenerationParameters()
    {
        var settings = Settings();
        var messages = new[] { new LlmChatMessage("user", "Summarize supplied evidence.") };
        var fingerprint = LlmCompletionFingerprint.Create(settings, messages, 0.2, 512);

        Assert.Equal(fingerprint, LlmCompletionFingerprint.Create(settings, messages, 0.2, 512));
        Assert.NotEqual(
            fingerprint,
            LlmCompletionFingerprint.Create(settings with { ApiKey = "another-secret" }, messages, 0.2, 512));
        Assert.NotEqual(
            fingerprint,
            LlmCompletionFingerprint.Create(settings with { Endpoint = "https://llm.example.test/v1" }, messages, 0.2, 512));
        Assert.NotEqual(
            fingerprint,
            LlmCompletionFingerprint.Create(settings with { ModelName = "another-model" }, messages, 0.2, 512));
        Assert.NotEqual(
            fingerprint,
            LlmCompletionFingerprint.Create(settings with { EnableThinking = true }, messages, 0.2, 512));
        Assert.NotEqual(
            fingerprint,
            LlmCompletionFingerprint.Create(settings, [new LlmChatMessage("user", "Different evidence.")], 0.2, 512));
        Assert.NotEqual(fingerprint, LlmCompletionFingerprint.Create(settings, messages, 0.3, 512));
        Assert.NotEqual(fingerprint, LlmCompletionFingerprint.Create(settings, messages, 0.2, 513));
        Assert.DoesNotContain("cache-test-secret", fingerprint, StringComparison.Ordinal);
        Assert.Equal(64, fingerprint.Length);
    }

    [Fact]
    public async Task SqliteCachePersistsOnlyUnexpiredEntriesAndUpdatesByFingerprint()
    {
        var cache = CreateCache();
        var fingerprint = new string('a', 64);
        var now = new DateTime(2026, 12, 28, 12, 0, 0, DateTimeKind.Utc);

        Assert.Null(await cache.GetAsync(fingerprint, now, CancellationToken.None));

        await cache.StoreAsync(
            fingerprint, "openai_compatible", "model-x", "first completion", "stop",
            now, now.AddHours(1), CancellationToken.None);
        var first = await cache.GetAsync(fingerprint, now.AddMinutes(30), CancellationToken.None);
        Assert.Equal(new CachedLlmCompletion("first completion", "stop"), first);

        await cache.StoreAsync(
            fingerprint, "openai_compatible", "model-x", "replacement", null,
            now.AddMinutes(10), now.AddHours(2), CancellationToken.None);
        Assert.Equal(
            new CachedLlmCompletion("replacement", null),
            await cache.GetAsync(fingerprint, now.AddHours(1), CancellationToken.None));
        Assert.Null(await cache.GetAsync(fingerprint, now.AddHours(2), CancellationToken.None));

        using var context = NocIfcDbContext.Create(":memory:");
        Assert.Contains(
            context.Database.GetMigrations(),
            migration => migration.Contains("AddLlmThinkingMode", StringComparison.Ordinal));
        Assert.Contains(
            context.Database.GetMigrations(),
            migration => migration.Contains("AddLlmCompletionCache", StringComparison.Ordinal));
    }

    [Fact]
    public async Task RepeatedCompletionIsServedFromSqliteWithoutAnotherProviderRequest()
    {
        var requests = 0;
        var client = CreateClient((request, _) =>
        {
            Interlocked.Increment(ref requests);
            if (request.Method == HttpMethod.Get)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }
            return Task.FromResult(JsonResponse(
                """{"choices":[{"message":{"content":"cached answer"},"finish_reason":"stop"}]}"""));
        });
        var cached = new CachedLlmChatCompletionClient(
            client,
            CreateCache(),
            NullLogger<CachedLlmChatCompletionClient>.Instance);
        var settings = Settings();
        var messages = new[] { new LlmChatMessage("user", "Unique cacheable evidence request.") };

        var first = await cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);
        var requestsAfterFirst = Volatile.Read(ref requests);
        var second = await cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.True(first.Success);
        Assert.True(second.Success);
        Assert.Equal("cached answer", first.Content);
        Assert.Equal(first.Content, second.Content);
        Assert.True(requestsAfterFirst > 0);
        Assert.Equal(requestsAfterFirst, requests);
    }

    [Fact]
    public async Task UncachedCompletionUsesProviderAndDoesNotReplaceTheCachedResponse()
    {
        var requests = 0;
        var client = CreateClient((request, _) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }

            var answer = Interlocked.Increment(ref requests) == 1
                ? "cached original"
                : "fresh uncached answer";
            return Task.FromResult(JsonResponse(
                $$"""{"choices":[{"message":{"content":"{{answer}}"},"finish_reason":"stop"}]}"""));
        });
        var cached = new CachedLlmChatCompletionClient(
            client,
            CreateCache(),
            NullLogger<CachedLlmChatCompletionClient>.Instance);
        var settings = Settings();
        var messages = new[] { new LlmChatMessage("user", "Unique request for an uncached completion.") };

        var first = await cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);
        var fresh = await cached.CompleteUncachedAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);
        var cachedAgain = await cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.Equal("cached original", first.Content);
        Assert.Equal("fresh uncached answer", fresh.Content);
        Assert.Equal("cached original", cachedAgain.Content);
        Assert.Equal(2, requests);
    }

    [Fact]
    public async Task ConcurrentIdenticalRequestsShareOneProviderCompletion()
    {
        var requests = 0;
        var requestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseResponse = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var client = CreateClient(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }
            Interlocked.Increment(ref requests);
            requestStarted.TrySetResult();
            return await releaseResponse.Task.WaitAsync(cancellationToken);
        });
        var cached = new CachedLlmChatCompletionClient(
            client,
            CreateCache(),
            NullLogger<CachedLlmChatCompletionClient>.Instance);
        var settings = Settings();
        var messages = new[] { new LlmChatMessage("user", "Unique concurrent cache request.") };

        var first = cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);
        await requestStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var second = cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);
        releaseResponse.TrySetResult(JsonResponse(
            """{"choices":[{"message":{"content":"single-flight answer"},"finish_reason":"stop"}]}"""));

        var results = await Task.WhenAll(first, second);

        Assert.All(results, result => Assert.True(result.Success));
        Assert.All(results, result => Assert.Equal("single-flight answer", result.Content));
        Assert.Equal(1, requests);
    }

    [Fact]
    public async Task CancellingOneWaiterDoesNotCancelSharedProviderCompletion()
    {
        var requests = 0;
        var requestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseResponse = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var client = CreateClient(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }

            Interlocked.Increment(ref requests);
            requestStarted.TrySetResult();
            return await releaseResponse.Task.WaitAsync(cancellationToken);
        });
        var cached = new CachedLlmChatCompletionClient(
            client,
            CreateCache(),
            NullLogger<CachedLlmChatCompletionClient>.Instance);
        var settings = Settings();
        var messages = new[] { new LlmChatMessage("user", "Unique cancel-isolated request.") };
        using var firstCancellation = new CancellationTokenSource();

        var first = cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), firstCancellation.Token);
        await requestStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var second = cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);
        firstCancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        releaseResponse.TrySetResult(JsonResponse(
            """{"choices":[{"message":{"content":"shared despite waiter cancellation"},"finish_reason":"stop"}]}"""));
        var result = await second.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.True(result.Success);
        Assert.Equal("shared despite waiter cancellation", result.Content);
        Assert.Equal(1, requests);
    }

    [Fact]
    public async Task FailedProviderResponsesAreNotCached()
    {
        var requests = 0;
        var client = CreateClient((request, _) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }
            Interlocked.Increment(ref requests);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        });
        var cached = new CachedLlmChatCompletionClient(
            client,
            CreateCache(),
            NullLogger<CachedLlmChatCompletionClient>.Instance);
        var settings = Settings();
        var messages = new[] { new LlmChatMessage("user", "Unique failed cache request.") };

        var first = await cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);
        var second = await cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.False(first.Success);
        Assert.False(second.Success);
        Assert.Equal(2, requests);
    }

    [Fact]
    public async Task IncompleteOutputTokenResponsesAreNotCached()
    {
        var requests = 0;
        var client = CreateClient((request, _) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }

            Interlocked.Increment(ref requests);
            return Task.FromResult(JsonResponse(
                """{"choices":[{"message":{"content":"partial answer"},"finish_reason":"output_limit_reached"}]}"""));
        });
        var cached = new CachedLlmChatCompletionClient(
            client,
            CreateCache(),
            NullLogger<CachedLlmChatCompletionClient>.Instance);
        var settings = Settings();
        var messages = new[] { new LlmChatMessage("user", "Unique truncated cache request.") };

        var first = await cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);
        var second = await cached.CompleteAsync(
            settings, messages, 0.2, 128, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.False(first.Success);
        Assert.False(second.Success);
        Assert.Equal("output_limit_reached", first.FinishReason);
        Assert.Equal("output_limit_reached", second.FinishReason);
        Assert.Equal(4, requests);
    }

    private SqliteLlmCompletionCache CreateCache()
    {
        var path = Path.Combine(_directory, $"{Guid.NewGuid():N}.sqlite3");
        DatabaseMigrator.Migrate(path);
        return new SqliteLlmCompletionCache(new SqliteConnectionFactory($"sqlite:///{path}"));
    }

    private static ProviderAwareLlmClient CreateClient(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) =>
        new(
            new HttpClient(new StubHandler(send)),
            new LlmEndpointPolicy(AllowPrivateEndpoints: true),
            new ImmediateLlmRequestAdmissionGate(),
            NullLogger<ProviderAwareLlmClient>.Instance);

    private static HttpResponseMessage JsonResponse(string json) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };

    private static LlmProviderSettings Settings() =>
        new("openai_compatible", "http://127.0.0.1:8000/v1", "cache-test-secret", "model-x");

    private sealed class StubHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }
}
