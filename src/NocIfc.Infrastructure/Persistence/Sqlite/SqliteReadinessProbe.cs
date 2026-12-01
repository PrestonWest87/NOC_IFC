using NocIfc.Infrastructure.Persistence.EntityFramework;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

// Ready when the database answers and is at the latest EF migration this build knows. Migrations
// are applied by NocIfc.Migrator before the hosts start; the hosts never migrate.
public sealed class SqliteReadinessProbe
{
    public static string ExpectedMigration => DatabaseMigrator.LatestMigrationId;

    private readonly SqliteConnectionFactory _connections;

    public SqliteReadinessProbe(SqliteConnectionFactory connections) => _connections = connections;

    public async Task<bool> IsReadyAsync(CancellationToken cancellationToken)
    {
        await using var connection = _connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT max(MigrationId) FROM __EFMigrationsHistory";
        return await command.ExecuteScalarAsync(cancellationToken) as string == ExpectedMigration;
    }
}
