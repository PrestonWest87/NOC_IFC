using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using Xunit;
using Xunit.Abstractions;

namespace NocIfc.Application.Tests;

// Runs against a migrated copy of an EF-managed database or supported Alembic head
// (NOC_IFC_DATABASE_PATH, or <repo>/data/noc_fusion.db when present), otherwise uses a freshly
// migrated temporary database. Unsupported legacy Alembic revisions are intentionally skipped; the source is never written.
public sealed class EntityFrameworkSchemaCompatibilityTests(ITestOutputHelper output)
{
    [Fact]
    public void EfModelMatchesSchemaAndReadsEveryRow()
    {
        var source = SupportedDatabasePath(DatabasePath());
        var temporary = Path.Combine(Path.GetTempPath(), $"noc-ifc-ef-read-{Guid.NewGuid():N}.db");
        try
        {
            if (source is null)
            {
                output.WriteLine("No real database; checked a freshly migrated one.");
            }
            else
            {
                using var from = new SqliteConnection($"Data Source={source};Mode=ReadOnly;Pooling=False");
                using var to = new SqliteConnection($"Data Source={temporary};Pooling=False");
                from.Open();
                to.Open();
                from.BackupDatabase(to);
            }
            DatabaseMigrator.Migrate(temporary);
            Check(temporary);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private string? SupportedDatabasePath(string? source)
    {
        if (source is null) return null;

        using var connection = new SqliteConnection($"Data Source={source};Mode=ReadOnly;Pooling=False");
        connection.Open();
        if (TableExists(connection, "__EFMigrationsHistory")) return source;
        if (!TableExists(connection, "alembic_version"))
        {
            output.WriteLine("Real database has no supported migration history; checked a freshly migrated one.");
            return null;
        }

        using var command = connection.CreateCommand();
        command.CommandText = "SELECT group_concat(version_num) FROM alembic_version";
        var revision = command.ExecuteScalar() as string;
        if (string.Equals(revision, DatabaseMigrator.AdoptedAlembicRevision, StringComparison.Ordinal)) return source;

        output.WriteLine($"Real database Alembic revision '{revision}' is unsupported by this release; checked a freshly migrated one.");
        return null;
    }

    private static bool TableExists(SqliteConnection connection, string table)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = $name";
        command.Parameters.AddWithValue("$name", table);
        return Convert.ToInt64(command.ExecuteScalar()) > 0;
    }

    private void Check(string path)
    {

        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        }.ToString();
        using var context = new NocIfcDbContext(
            new DbContextOptionsBuilder<NocIfcDbContext>().UseSqlite(connectionString).Options);
        context.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;

        using var connection = new SqliteConnection(connectionString);
        connection.Open();
        // External JMS, the LLM cache, and SQLite-owned Microsoft SSO state are intentionally not EF entity sets.
        var dbTables = Strings(connection, """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
              AND name NOT LIKE 'sqlite_%'
              AND name NOT IN (
                  'alembic_version',
                  '__EFMigrationsHistory',
                  '__EFMigrationsLock',
                  'jms_crime_incidents',
                  'llm_completion_cache',
                  'microsoft_sso_flows',
                  'microsoft_sso_identities',
                  'microsoft_sso_settings')
            """);
        var entityTypes = context.Model.GetEntityTypes().ToList();

        Assert.Equal(dbTables.Order(), entityTypes.Select(e => e.GetTableName()!).Order());

        var set = typeof(DbContext).GetMethod(nameof(DbContext.Set), Type.EmptyTypes)!;
        foreach (var entity in entityTypes)
        {
            var table = entity.GetTableName()!;
            var dbColumns = Strings(connection, $"SELECT name FROM pragma_table_info('{table}')");
            var efColumns = entity.GetProperties().Select(p => p.GetColumnName()).ToList();
            Assert.True(dbColumns.Order().SequenceEqual(efColumns.Order()),
                $"{table}: db [{string.Join(",", dbColumns.Except(efColumns))}] ef [{string.Join(",", efColumns.Except(dbColumns))}]");

            // Materializes every column of every row, so any value EF cannot convert fails here.
            var rows = ((IEnumerable<object>)set.MakeGenericMethod(entity.ClrType).Invoke(context, null)!).Count();
            output.WriteLine($"{table}: {rows} rows");
        }
    }

    private static List<string> Strings(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        using var reader = command.ExecuteReader();
        var values = new List<string>();
        while (reader.Read())
        {
            values.Add(reader.GetString(0));
        }
        return values;
    }

    internal static string? DatabasePath()
    {
        var configured = Environment.GetEnvironmentVariable("NOC_IFC_DATABASE_PATH");
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return File.Exists(configured) ? configured : throw new FileNotFoundException(configured);
        }
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "NocIfc.sln")))
            {
                var candidate = Path.Combine(dir.FullName, "data", "noc_fusion.db");
                return File.Exists(candidate) ? candidate : null;
            }
        }
        return null;
    }
}
