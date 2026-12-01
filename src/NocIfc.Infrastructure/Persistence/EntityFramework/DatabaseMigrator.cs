using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace NocIfc.Infrastructure.Persistence.EntityFramework;

// Brings a database to the latest EF migration. Supported starting points:
//   * empty or missing file            -> the baseline migration creates the schema
//   * Alembic 20261125_0025 database   -> adopted: the baseline is recorded as applied after the
//                                          schema is verified against the embedded snapshot
//   * EF-managed database              -> pending migrations are applied
// Anything else (older Alembic revisions, unknown schemas) is refused without changes.
public static class DatabaseMigrator
{
    public const string AdoptedAlembicRevision = "20261125_0025";

    private static readonly Lazy<string[]> KnownMigrations = new(() =>
    {
        using var context = NocIfcDbContext.Create(":memory:");
        return context.Database.GetMigrations().ToArray();
    });

    public static string LatestMigrationId => KnownMigrations.Value[^1];

    private static string BaselineMigrationId => KnownMigrations.Value[0];

    public static IReadOnlyList<string> Migrate(string databasePath, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        using var context = NocIfcDbContext.Create(databasePath);
        if (AdoptAlembicDatabase(context))
        {
            logger.LogInformation("Adopted Alembic revision {Revision} database as EF migration {Migration}.",
                AdoptedAlembicRevision, BaselineMigrationId);
        }

        var pending = context.Database.GetPendingMigrations().ToArray();
        context.Database.Migrate();
        foreach (var migration in pending)
        {
            logger.LogInformation("Applied EF migration {Migration}.", migration);
        }
        return pending;
    }

    private static bool AdoptAlembicDatabase(NocIfcDbContext context)
    {
        var connection = (SqliteConnection)context.Database.GetDbConnection();
        context.Database.OpenConnection();
        try
        {
            if (TableExists(connection, "__EFMigrationsHistory"))
            {
                return false;
            }

            if (!TableExists(connection, "alembic_version"))
            {
                if (Scalar(connection, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'") is not 0L)
                {
                    throw new InvalidOperationException(
                        "The database has tables but neither EF nor Alembic migration history; refusing to migrate it.");
                }
                return false;
            }

            var revision = Scalar(connection, "SELECT group_concat(version_num) FROM alembic_version") as string;
            if (revision != AdoptedAlembicRevision)
            {
                throw new InvalidOperationException(
                    $"Alembic revision '{revision}' cannot be adopted; only {AdoptedAlembicRevision} is supported. "
                    + "Upgrade it to that revision with the final Python release first.");
            }

            var expected = SchemaSnapshot.AlembicBaseline();
            var actual = SchemaSnapshot.Read(connection);
            if (!expected.SequenceEqual(actual))
            {
                throw new InvalidOperationException(
                    $"The Alembic {AdoptedAlembicRevision} database schema differs from the EF baseline; refusing to adopt it.\n"
                    + SchemaSnapshot.Diff(expected, actual));
            }

            var history = context.GetService<IHistoryRepository>();
            using var transaction = connection.BeginTransaction();
            Execute(connection, transaction, history.GetCreateIfNotExistsScript());
            Execute(connection, transaction, history.GetInsertScript(new HistoryRow(BaselineMigrationId, ProductInfo.GetVersion())));
            transaction.Commit();
            return true;
        }
        finally
        {
            context.Database.CloseConnection();
        }
    }

    private static bool TableExists(SqliteConnection connection, string name)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = $name";
        command.Parameters.AddWithValue("$name", name);
        return command.ExecuteScalar() is not null;
    }

    private static object? Scalar(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    private static void Execute(SqliteConnection connection, SqliteTransaction transaction, string sql)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }
}
