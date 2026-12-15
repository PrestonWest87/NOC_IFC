using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.EntityFramework.Entities;
using Xunit;

namespace NocIfc.Application.Tests;

// EF writes must keep the storage conventions of the existing (formerly SQLAlchemy-written) data:
// date text format, Python-side defaults, and on-update timestamps. Runs on a freshly migrated
// temporary database.
public sealed class EntityFrameworkWriteCompatibilityTests
{
    private const string SqlAlchemyDateTimePattern = @"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6}$";

    [Fact]
    public void ContractColumnsExistInEfModel()
    {
        using var context = ModelOnlyContext();
        var model = context.Model.GetEntityTypes().ToDictionary(
            e => e.GetTableName()!, e => e.GetProperties().Select(p => p.GetColumnName()).ToHashSet());

        foreach (var (table, columns) in Contract())
        {
            Assert.True(model.ContainsKey(table), $"contract table {table} not in EF model");
            foreach (var column in columns.Keys)
            {
                Assert.True(model[table].Contains(column), $"contract column {table}.{column} not in EF model");
            }
        }
    }

    [Fact]
    public void NonNullableValueDefaultsAreSetByConstructors()
    {
        using var context = ModelOnlyContext();
        var contract = Contract();
        foreach (var entity in context.Model.GetEntityTypes())
        {
            if (!contract.TryGetValue(entity.GetTableName()!, out var columns))
            {
                continue;
            }
            var instance = Activator.CreateInstance(entity.ClrType)!;
            foreach (var property in entity.GetProperties())
            {
                var type = property.ClrType;
                if (!type.IsValueType || Nullable.GetUnderlyingType(type) is not null || type == typeof(DateTime)
                    || !columns.TryGetValue(property.GetColumnName(), out var rule)
                    || !rule.TryGetProperty("insert", out var insert) || insert.GetProperty("kind").GetString() != "value")
                {
                    continue;
                }

                var value = insert.GetProperty("value");
                object expected = type == typeof(bool)
                    ? value.ValueKind is JsonValueKind.Number ? value.GetInt64() != 0 : value.GetBoolean()
                    : Convert.ChangeType(value.GetDouble(), type);
                Assert.True(Equals(expected, property.PropertyInfo!.GetValue(instance)),
                    $"{entity.ClrType.Name}.{property.Name} must default to {expected}; add it to EntityDefaults.cs");
            }
        }
    }

    [Fact]
    public void EfWritesMatchSqlAlchemyStorage()
    {
        var copy = Path.Combine(Path.GetTempPath(), $"noc-ifc-ef-{Guid.NewGuid():N}.db");
        DatabaseMigrator.Migrate(copy);

        try
        {
            using var context = new NocIfcDbContext(new DbContextOptionsBuilder<NocIfcDbContext>()
                .UseSqlite($"Data Source={copy};Pooling=False").Options);

            var article = new Article { Title = "ef-write-check", Link = $"https://example.invalid/{Guid.NewGuid():N}" };
            var enabled = new User { Username = $"ef-enabled-{Guid.NewGuid():N}", AccountType = "display" };
            var disabled = new User { Username = $"ef-disabled-{Guid.NewGuid():N}", AccountType = "display", IsActive = false };
            var template = new OperationalEmailTemplate
            {
                TemplateKey = $"ef_check_{Guid.NewGuid():N}", Label = "EF check", DefaultSubject = "s", DefaultBody = "b",
            };
            context.AddRange(article, enabled, disabled, template);
            context.SaveChanges();

            var article_ = Row(copy, $"SELECT published_date, ingested_at, category, score, is_pinned, enrichment_status FROM articles WHERE id = {article.Id}");
            Assert.Matches(SqlAlchemyDateTimePattern, (string)article_[0]);
            Assert.Matches(SqlAlchemyDateTimePattern, (string)article_[1]);
            Assert.Equal(new object[] { "General", 0.0, 0L, "pending" }, article_[2..]);

            Assert.Equal(1L, Row(copy, $"SELECT is_active FROM users WHERE id = {enabled.Id}")[0]);
            Assert.Equal(0L, Row(copy, $"SELECT is_active FROM users WHERE id = {disabled.Id}")[0]);
            Assert.Equal(new object[] { "analyst", "No Shift", "standard" },
                Row(copy, $"SELECT role, default_shift, theme FROM users WHERE id = {enabled.Id}"));

            var inserted = Row(copy, $"SELECT created_at, updated_at, description, default_to, default_cc, default_bcc FROM operational_email_templates WHERE id = {template.Id}");
            Assert.Matches(SqlAlchemyDateTimePattern, (string)inserted[0]);
            Assert.Equal(new object[] { "", "", "", "" }, inserted[2..]);

            // onupdate=utcnow fires when another column changes and the timestamp was not set explicitly.
            Thread.Sleep(5);
            template.Label = "EF check updated";
            context.SaveChanges();
            var updated = (string)Row(copy, $"SELECT updated_at FROM operational_email_templates WHERE id = {template.Id}")[0];
            Assert.Matches(SqlAlchemyDateTimePattern, updated);
            Assert.True(string.CompareOrdinal(updated, (string)inserted[1]) > 0, "updated_at did not advance");

            // EF reads back what it wrote, including DateTime round-trip at microsecond precision.
            context.ChangeTracker.Clear();
            var reloaded = context.OperationalEmailTemplates.Single(t => t.Id == template.Id);
            Assert.Equal(updated, reloaded.UpdatedAt.ToString(NocIfcDbContext.SqlAlchemyDateTimeFormat));
            Assert.Equal(DateTimeKind.Utc, reloaded.UpdatedAt.Kind);

            // Query parameters use the same text format, so boundary comparisons are exact.
            Assert.Equal(1, context.OperationalEmailTemplates.Count(t => t.Id == template.Id && t.UpdatedAt == reloaded.UpdatedAt));
        }
        finally
        {
            File.Delete(copy);
        }
    }

    private static NocIfcDbContext ModelOnlyContext() =>
        new(new DbContextOptionsBuilder<NocIfcDbContext>().UseSqlite("Data Source=:memory:").Options);

    private static Dictionary<string, Dictionary<string, JsonElement>> Contract()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var path = Path.Combine(dir.FullName, "contracts", "column_defaults.json");
            if (File.Exists(path))
            {
                return JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, JsonElement>>>(File.ReadAllText(path))!;
            }
        }
        throw new FileNotFoundException("contracts/column_defaults.json");
    }

    private static object[] Row(string database, string sql)
    {
        using var connection = new SqliteConnection($"Data Source={database};Mode=ReadOnly;Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        using var reader = command.ExecuteReader();
        Assert.True(reader.Read(), sql);
        var values = new object[reader.FieldCount];
        reader.GetValues(values);
        return values;
    }
}
