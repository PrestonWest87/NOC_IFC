using Microsoft.Data.Sqlite;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteReadinessProbeTests
{
    [Fact]
    public async Task ReadinessRequiresTheLatestEfMigration()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"noc-ifc-schema-{Guid.NewGuid():N}.sqlite");
        try
        {
            var probe = new SqliteReadinessProbe(new SqliteConnectionFactory($"sqlite:///{databasePath}"));
            await using (var connection = new SqliteConnection($"Data Source={databasePath};Pooling=False"))
            {
                await connection.OpenAsync();
            }
            await Assert.ThrowsAsync<SqliteException>(() => probe.IsReadyAsync(CancellationToken.None));

            DatabaseMigrator.Migrate(databasePath);
            Assert.True(await probe.IsReadyAsync(CancellationToken.None));

            await using (var connection = new SqliteConnection($"Data Source={databasePath};Pooling=False"))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();
                command.CommandText = "INSERT INTO __EFMigrationsHistory VALUES ('99990101000000_FromANewerBuild', '10.0.0')";
                await command.ExecuteNonQueryAsync();
            }
            Assert.False(await probe.IsReadyAsync(CancellationToken.None));
        }
        finally
        {
            File.Delete(databasePath);
        }
    }
}
