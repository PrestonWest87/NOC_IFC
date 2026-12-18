using Microsoft.Data.Sqlite;
using NocIfc.Domain.Threat;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteThreatSourceSyncStoreTests
{
    [Fact]
    public async Task UpsertReplacesOneSourceRowAndRoundTripsSafeSyncFields()
    {
        var (path, store) = CreateStore();
        try
        {
            var attemptedAt = new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc);
            var succeededAt = attemptedAt;
            var initial = new ThreatSourceSyncState(
                "rss:42", ThreatSourceKinds.RssFeed, attemptedAt, succeededAt, null, 200, 21, 0, 0);

            await store.UpsertAsync(initial, CancellationToken.None);
            var read = await store.GetAsync("rss:42", CancellationToken.None);
            Assert.Equal(initial with
            {
                LastAttemptAt = DateTime.SpecifyKind(attemptedAt, DateTimeKind.Unspecified),
                LastSuccessAt = DateTime.SpecifyKind(succeededAt, DateTimeKind.Unspecified),
            }, read);

            var failed = initial with
            {
                LastAttemptAt = attemptedAt.AddMinutes(1),
                LastFailureKind = ThreatSourceFailureKinds.Timeout,
                LastHttpStatus = null,
                ItemsSeen = null,
                ItemsAdded = null,
            };
            await store.UpsertAsync(failed, CancellationToken.None);

            var all = await store.GetAllAsync(CancellationToken.None);
            Assert.Single(all);
            Assert.Equal(ThreatSourceFailureKinds.Timeout, all[0].LastFailureKind);
            Assert.Equal(succeededAt, all[0].LastSuccessAt);
            Assert.Null(await store.GetAsync("rss:missing", CancellationToken.None));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task RejectsInvalidStatesAtTheStoreAndDatabaseBoundaries()
    {
        var (path, store) = CreateStore();
        try
        {
            var state = new ThreatSourceSyncState(
                "rss:1", ThreatSourceKinds.RssFeed, DateTime.UtcNow, null, null, null, null, null, null);
            await Assert.ThrowsAsync<ArgumentException>(() => store.UpsertAsync(
                state with { SourceKind = "unknown" }, CancellationToken.None));
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => store.UpsertAsync(
                state with { LastHttpStatus = 600 }, CancellationToken.None));
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => store.UpsertAsync(
                state with { ItemsSeen = -1 }, CancellationToken.None));

            using var connection = new SqliteConnection($"Data Source={path};Pooling=False");
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                INSERT INTO threat_source_sync_state(source_key, source_kind, last_attempt_at)
                VALUES ('bad', 'unknown', '2026-12-10 12:00:00.000000')
                """;
            Assert.Throws<SqliteException>(() => command.ExecuteNonQuery());
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static (string Path, SqliteThreatSourceSyncStore Store) CreateStore()
    {
        var path = Path.Combine(Path.GetTempPath(), $"nocifc-threat-sync-{Guid.NewGuid():N}.sqlite");
        using (File.Create(path)) { }
        DatabaseMigrator.Migrate(path);
        var store = new SqliteThreatSourceSyncStore(new SqliteConnectionFactory($"sqlite:///{path}"));
        return (path, store);
    }
}
