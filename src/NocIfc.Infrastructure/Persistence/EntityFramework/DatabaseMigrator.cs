using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace NocIfc.Infrastructure.Persistence.EntityFramework;

// Brings a database to the latest EF migration. Supported starting points:
//   * empty or missing file            -> the baseline migration creates the schema
//   * Alembic 20261125_0025 database   -> adopted after the canonical or known legacy shape is
//                                          verified; any legacy repair and baseline record are atomic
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

    public static string BaselineMigrationId => KnownMigrations.Value[0];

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

    /// <summary>
    /// Switches the database to auto_vacuum=INCREMENTAL once, so the Worker's retention cleanup can return freed
    /// pages to the filesystem. The one-time VACUUM rewrites the file: it needs free disk space up to twice the
    /// database size (a temporary copy in TMPDIR plus the rewrite in the WAL) and must run before the other hosts open it. Returns whether the switch happened.
    /// </summary>
    public static bool EnableIncrementalVacuum(string databasePath, ILogger? logger = null)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = databasePath, Pooling = false }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA auto_vacuum";
        if (Convert.ToInt64(command.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture) == 2) return false;
        (logger ?? NullLogger.Instance).LogInformation("Enabling incremental auto-vacuum on {Path}; this rewrites the database once.", databasePath);
        command.CommandText = "PRAGMA auto_vacuum = INCREMENTAL; VACUUM;";
        command.ExecuteNonQuery();
        return true;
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
            using var transaction = connection.BeginTransaction();
            var actual = SchemaSnapshot.Read(connection, transaction);
            if (!expected.SequenceEqual(actual))
            {
                if (!SchemaSnapshot.IsCompatibleLegacyAlembicShape(expected, actual))
                {
                    throw SchemaMismatch(expected, actual);
                }

                ValidateLegacyAlembicData(connection, transaction, actual);
                NormalizeLegacyAlembicShape(connection, transaction, actual);
                actual = SchemaSnapshot.Read(connection, transaction);
                if (!SchemaSnapshot.IsCompatibleLegacyAlembicShape(expected, actual))
                {
                    throw SchemaMismatch(expected, actual);
                }
            }

            var history = context.GetService<IHistoryRepository>();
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

    private static bool ColumnExists(SqliteConnection connection, SqliteTransaction transaction, string table, string column)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = $"SELECT count(*) FROM pragma_table_info('{table}') WHERE name = $column";
        command.Parameters.AddWithValue("$column", column);
        return Convert.ToInt64(command.ExecuteScalar()) != 0;
    }

    private static void ValidateLegacyAlembicData(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IReadOnlyList<string> actual)
    {
        if (Count(connection, transaction, "SELECT count(*) FROM users WHERE created_at IS NULL") != 0)
        {
            throw new InvalidOperationException("The legacy users table contains rows without created_at; refusing to invent account timestamps.");
        }

        if (actual.Contains("column monitored_locations.priority type=INTEGER notnull=0 default=null pk=0", StringComparer.Ordinal)
            && Count(connection, transaction,
                "SELECT count(*) FROM monitored_locations WHERE priority IS NOT NULL AND typeof(priority) <> 'text'") != 0)
        {
            throw new InvalidOperationException("The legacy monitored-location priorities contain non-text values; refusing to adopt them as strings.");
        }
    }

    private static void NormalizeLegacyAlembicShape(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IReadOnlyList<string> actual)
    {
        var addedCrimeDispatchFlag = !ColumnExists(connection, transaction, "crime_incidents", "is_alert_dispatched");
        if (addedCrimeDispatchFlag)
        {
            Execute(connection, transaction, "ALTER TABLE crime_incidents ADD COLUMN is_alert_dispatched BOOLEAN");
            Execute(connection, transaction,
                "UPDATE crime_incidents SET is_alert_dispatched = 0 WHERE is_alert_dispatched IS NULL");
            Execute(connection, transaction,
                "CREATE INDEX IF NOT EXISTS ix_crime_incidents_is_alert_dispatched ON crime_incidents(is_alert_dispatched)");
        }

        if (!actual.Contains("index node_aliases(node_pattern) unique=1 origin=c", StringComparer.Ordinal)) return;
        var indexName = ReadNodePatternUniqueIndex(connection, transaction)
            ?? throw new InvalidOperationException("The legacy node-alias unique index could not be identified safely.");
        Execute(connection, transaction, $"DROP INDEX \"{indexName.Replace("\"", "\"\"", StringComparison.Ordinal)}\"");
        Execute(connection, transaction,
            $"CREATE INDEX \"{indexName.Replace("\"", "\"\"", StringComparison.Ordinal)}\" ON node_aliases(node_pattern)");
    }

    private static string? ReadNodePatternUniqueIndex(SqliteConnection connection, SqliteTransaction transaction)
    {
        using var list = connection.CreateCommand();
        list.Transaction = transaction;
        list.CommandText = "SELECT name FROM pragma_index_list('node_aliases') WHERE \"unique\" = 1 AND origin = 'c'";
        var indexes = new List<string>();
        using (var reader = list.ExecuteReader())
        {
            while (reader.Read()) indexes.Add(reader.GetString(0));
        }
        var matches = new List<string>();
        foreach (var name in indexes)
        {
            using var columns = connection.CreateCommand();
            columns.Transaction = transaction;
            columns.CommandText = $"SELECT name FROM pragma_index_info('{name.Replace("'", "''", StringComparison.Ordinal)}') ORDER BY seqno";
            using var columnReader = columns.ExecuteReader();
            var names = new List<string>();
            while (columnReader.Read()) names.Add(columnReader.GetString(0));
            if (names.SequenceEqual(["node_pattern"], StringComparer.Ordinal)) matches.Add(name);
        }
        return matches.Count == 1 ? matches[0] : null;
    }

    private static long Count(SqliteConnection connection, SqliteTransaction transaction, string sql) =>
        Convert.ToInt64(Scalar(connection, sql, transaction));

    private static object? Scalar(SqliteConnection connection, string sql, SqliteTransaction? transaction = null)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    private static InvalidOperationException SchemaMismatch(IReadOnlyList<string> expected, IReadOnlyList<string> actual) =>
        new($"The Alembic {AdoptedAlembicRevision} database schema differs from the EF baseline; refusing to adopt it.\n"
            + SchemaSnapshot.Diff(expected, actual));

    private static void Execute(SqliteConnection connection, SqliteTransaction transaction, string sql)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }
}
