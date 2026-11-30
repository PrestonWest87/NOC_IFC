using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using Xunit;
using Xunit.Abstractions;

namespace NocIfc.Application.Tests;

// Runs against a real Alembic-managed database opened read-only: set NOC_IFC_DATABASE_PATH,
// or it uses <repo>/data/noc_fusion.db when present. Nothing is written.
public sealed class EntityFrameworkSchemaCompatibilityTests(ITestOutputHelper output)
{
    [Fact]
    public void EfModelMatchesSchemaAndReadsEveryRow()
    {
        var path = DatabasePath();
        if (path is null)
        {
            output.WriteLine("SKIPPED: no database; set NOC_IFC_DATABASE_PATH.");
            return;
        }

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
        var dbTables = Strings(connection, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'");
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

    private static string? DatabasePath()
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
