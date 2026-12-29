using NocIfc.Infrastructure.Integrations.Llm;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SharedFileLlmRequestAdmissionGateTests
{
    [Fact]
    public async Task SerializesRequestsFromMultipleGateInstancesAndPacesTheNextRequest()
    {
        var directory = Directory.CreateTempSubdirectory("noc-llm-gate-");
        try
        {
            var databasePath = Path.Combine(directory.FullName, "noc.sqlite");
            var firstGate = new SharedFileLlmRequestAdmissionGate(databasePath);
            var secondGate = new SharedFileLlmRequestAdmissionGate(databasePath);
            var activeRequests = 0;
            var maximumActiveRequests = 0;

            var startedAt = DateTime.UtcNow;
            await Task.WhenAll(Enumerable.Range(0, 3).Select(async index =>
            {
                var gate = index % 2 == 0 ? firstGate : secondGate;
                await using var lease = await gate.AcquireAsync(CancellationToken.None);
                var active = Interlocked.Increment(ref activeRequests);
                UpdateMaximum(ref maximumActiveRequests, active);
                await Task.Delay(30);
                Interlocked.Decrement(ref activeRequests);
            }));
            var elapsed = DateTime.UtcNow - startedAt;

            Assert.Equal(1, maximumActiveRequests);
            Assert.True(elapsed >= TimeSpan.FromSeconds(2),
                $"Expected the inter-request idle interval, but all requests completed in {elapsed}.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static void UpdateMaximum(ref int maximum, int candidate)
    {
        int current;
        do
        {
            current = Volatile.Read(ref maximum);
            if (candidate <= current) return;
        } while (Interlocked.CompareExchange(ref maximum, candidate, current) != current);
    }
}
