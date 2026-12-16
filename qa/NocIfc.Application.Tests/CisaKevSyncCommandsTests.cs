using NocIfc.Application.Abstractions.Threat;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class CisaKevSyncCommandsTests
{
    [Fact]
    public async Task FetchesCatalogAndPersistsOnlyThroughTheKevStore()
    {
        var entries = new[]
        {
            new CisaKevEntry(0, "CVE-2026-1234", "Vendor", "Product", "Vulnerability", DateTime.UtcNow, "Details", "Action", "2026-12-01"),
        };
        var catalog = new StubCatalog(entries);
        var store = new StubKevStore();

        var result = await new CisaKevSyncCommands(catalog, store).ExecuteAsync(CancellationToken.None);

        Assert.Equal(1, catalog.Calls);
        Assert.Equal(entries, store.Inserted);
        Assert.Equal(3, result.AddedCount);
    }

    [Fact]
    public async Task RecordsHealthyEmptyAndFailedPollStateWithoutLosingLastSuccess()
    {
        var sourceSync = new StubSourceSyncStore();
        var now = DateTime.UtcNow;
        await sourceSync.UpsertAsync(new ThreatSourceSyncState(
            ThreatSourceKeys.CisaKev, ThreatSourceKinds.CisaKev, now.AddMinutes(-1), now.AddMinutes(-1),
            null, null, 10, 4, 2), CancellationToken.None);
        var empty = new CisaKevSyncCommands(new StubCatalog([]), new StubKevStore(0), sourceSync);

        await empty.ExecuteAsync(CancellationToken.None);

        var healthyEmpty = await sourceSync.GetAsync(ThreatSourceKeys.CisaKev, CancellationToken.None);
        Assert.Equal(0, healthyEmpty?.ItemsSeen);
        Assert.Equal(0, healthyEmpty?.ItemsAdded);
        Assert.Null(healthyEmpty?.LastFailureKind);

        var failed = new CisaKevSyncCommands(new FailingCatalog(), new StubKevStore(), sourceSync);
        await Assert.ThrowsAsync<InvalidDataException>(() => failed.ExecuteAsync(CancellationToken.None));
        var failedState = await sourceSync.GetAsync(ThreatSourceKeys.CisaKev, CancellationToken.None);
        Assert.Equal(ThreatSourceFailureKinds.Parse, failedState?.LastFailureKind);
        Assert.Equal(healthyEmpty?.LastSuccessAt, failedState?.LastSuccessAt);
    }

    private sealed class StubCatalog(IReadOnlyList<CisaKevEntry> entries) : ICisaKevCatalogProvider
    {
        public int Calls { get; private set; }
        public Task<IReadOnlyList<CisaKevEntry>> FetchAsync(CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(entries);
        }
    }

    private sealed class StubKevStore(int added = 3) : ICisaKevStore
    {
        public IReadOnlyList<CisaKevEntry> Inserted { get; private set; } = [];
        public Task<int> InsertMissingAsync(IReadOnlyList<CisaKevEntry> entries, CancellationToken cancellationToken)
        {
            Inserted = entries;
            return Task.FromResult(added);
        }
        public Task<IReadOnlyList<CisaKevEntry>> GetRecentAsync(int limit, DateTime addedAfterUtc, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<CisaKevEntry>>([]);
    }

    private sealed class FailingCatalog : ICisaKevCatalogProvider
    {
        public Task<IReadOnlyList<CisaKevEntry>> FetchAsync(CancellationToken cancellationToken) =>
            throw new InvalidDataException("Invalid provider data.");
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
