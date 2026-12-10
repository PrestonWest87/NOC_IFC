using System.Net;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class CrimeDataSyncCommandsTests
{
    [Fact]
    public async Task RecordsSuccessfulEmptyPollAndFailureWhileRetainingLastGoodTime()
    {
        var sourceSync = new StubSourceSyncStore();
        var empty = new CrimeDataSyncCommands(
            new StubProvider(new CrimeDataSyncOutcome(0, 0, 0, 200, 15)), sourceSync);

        await empty.ExecuteAsync(CancellationToken.None);

        var healthyEmpty = await sourceSync.GetAsync(ThreatSourceKeys.Crime, CancellationToken.None);
        Assert.Equal(0, healthyEmpty?.ItemsSeen);
        Assert.Equal(0, healthyEmpty?.ItemsAdded);
        Assert.Null(healthyEmpty?.LastFailureKind);

        var provider = new StubProvider(new HttpRequestException("service unavailable", null, HttpStatusCode.ServiceUnavailable));
        var commands = new CrimeDataSyncCommands(provider, sourceSync);
        await Assert.ThrowsAsync<HttpRequestException>(() => commands.ExecuteAsync(CancellationToken.None));

        var failed = await sourceSync.GetAsync(ThreatSourceKeys.Crime, CancellationToken.None);
        Assert.Equal(ThreatSourceFailureKinds.Http, failed?.LastFailureKind);
        Assert.Equal((int)HttpStatusCode.ServiceUnavailable, failed?.LastHttpStatus);
        Assert.Equal(healthyEmpty?.LastSuccessAt, failed?.LastSuccessAt);
    }

    private sealed class StubProvider(CrimeDataSyncOutcome outcome) : ICrimeDataSyncProvider
    {
        public StubProvider(Exception exception) : this(new CrimeDataSyncOutcome(0, 0)) => _exception = exception;
        private readonly Exception? _exception;

        public Task<CrimeDataSyncOutcome> SyncAsync(CancellationToken cancellationToken) =>
            _exception is null ? Task.FromResult(outcome) : Task.FromException<CrimeDataSyncOutcome>(_exception);
    }

    private sealed class StubSourceSyncStore : IThreatSourceSyncStore
    {
        private readonly Dictionary<string, ThreatSourceSyncState> _states = new(StringComparer.Ordinal);
        public Task<ThreatSourceSyncState?> GetAsync(string sourceKey, CancellationToken cancellationToken) =>
            Task.FromResult(_states.GetValueOrDefault(sourceKey));
        public Task<IReadOnlyList<ThreatSourceSyncState>> GetAllAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<ThreatSourceSyncState>>(_states.Values.ToArray());
        public Task UpsertAsync(ThreatSourceSyncState state, CancellationToken cancellationToken)
        {
            _states[state.SourceKey] = state;
            return Task.CompletedTask;
        }
    }
}
