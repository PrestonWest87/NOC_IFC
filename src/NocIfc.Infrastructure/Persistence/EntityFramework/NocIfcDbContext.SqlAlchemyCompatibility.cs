using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

namespace NocIfc.Infrastructure.Persistence.EntityFramework;

// Keeps EF writes in the storage conventions of the existing data, which SQLAlchemy wrote before the
// EF cut-over: date text format, app-applied column defaults, and on-update timestamps.
// Hand-written; never regenerate the scaffolded NocIfcDbContext.cs over a migrated database's
// changes - add new entities/columns by hand and create a migration.
public partial class NocIfcDbContext
{
    // SQLAlchemy's SQLite DateTime storage format. EF's default trims trailing zeros, which breaks
    // text ordering against SQLAlchemy values (".1" sorts before ".100000").
    public const string SqlAlchemyDateTimeFormat = "yyyy-MM-dd HH:mm:ss.ffffff";

    private static readonly Lazy<IReadOnlyDictionary<string, Dictionary<string, ColumnRule>>> ColumnDefaults =
        new(LoadColumnDefaults);

    public static NocIfcDbContext Create(string databasePath, SqliteOpenMode mode = SqliteOpenMode.ReadWriteCreate) =>
        new(new DbContextOptionsBuilder<NocIfcDbContext>()
            .UseSqlite(new SqliteConnectionStringBuilder { DataSource = databasePath, Mode = mode, Pooling = false }.ToString())
            .Options);

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        configurationBuilder.Properties<DateTime>().HaveConversion<SqlAlchemyDateTimeConverter>();
        // Alembic created only the foreign-key indexes the schema declares; the scaffolded model
        // lists them explicitly, so EF must not add its own.
        configurationBuilder.Conventions.Remove(typeof(Microsoft.EntityFrameworkCore.Metadata.Conventions.ForeignKeyIndexConvention));
    }

    // `server_default=text("0")` columns. The scaffolder skips a default equal to the CLR default.
    private static readonly (string Table, string Column)[] ZeroServerDefaults =
    [
        ("fiber_email_contacts", "sort_order"), ("monitored_location_contacts", "sort_order"),
        ("network_order_circuits", "sort_order"), ("onpage_email_contacts", "sort_order"),
        ("operational_emails", "bcc_copy_only"), ("solarwinds_alerts", "needs_dispatch"),
        ("system_config", "gmail_smtp_enabled"),
    ];

    // Model corrections so EF behaves like, and migrations recreate, the Alembic 20261125_0025 schema
    // (verified by SchemaSnapshot against the embedded baseline).
    partial void OnModelCreatingPartial(ModelBuilder modelBuilder)
    {
        foreach (var entity in modelBuilder.Model.GetEntityTypes())
        {
            // SQLAlchemy declares `id INTEGER NOT NULL, ..., PRIMARY KEY (id)`: a rowid alias that SQLite
            // assigns. The scaffolder marked these ValueGeneratedNever. (The baseline migration omits
            // AUTOINCREMENT to match Alembic; see its header.)
            if (entity.FindPrimaryKey()?.Properties is [var key] && (key.ClrType == typeof(int) || key.ClrType == typeof(long)))
            {
                key.ValueGenerated = ValueGenerated.OnAdd;
            }
        }

        // SQLAlchemy `unique=True` columns are inline UNIQUE constraints (alongside a separate unique
        // index); the scaffolder turned them into indexes whose names collide case-insensitively.
        ReplaceIndexWithUniqueConstraint<OperationalEmailSignature>(modelBuilder, "IX_operational_email_signatures_name", e => e.Name);
        ReplaceIndexWithUniqueConstraint<OperationalEmailTemplate>(modelBuilder, "IX_operational_email_templates_template_key", e => e.TemplateKey);

        foreach (var (table, column) in ZeroServerDefaults)
        {
            var property = modelBuilder.Model.GetEntityTypes().Single(e => e.GetTableName() == table)
                .GetProperties().Single(p => p.GetColumnName() == column);
            property.SetDefaultValueSql("0");
            // Keep the DDL default but always send the value, as SQLAlchemy does; otherwise EF would
            // omit an explicit false/0 and rely on the database default.
            property.ValueGenerated = ValueGenerated.Never;
        }
    }

    private static void ReplaceIndexWithUniqueConstraint<TEntity>(
        ModelBuilder modelBuilder, string indexName, System.Linq.Expressions.Expression<Func<TEntity, object?>> column)
        where TEntity : class
    {
        var entity = modelBuilder.Entity<TEntity>();
        entity.Metadata.RemoveIndex(entity.Metadata.FindIndex(indexName)
            ?? throw new InvalidOperationException($"Scaffolded index {indexName} not found."));
        entity.HasAlternateKey(column!);
    }

    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        ApplySqlAlchemyDefaults();
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    public override Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        ApplySqlAlchemyDefaults();
        return base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    // Applies app-side column defaults (on insert, when unset) and on-update values (when the column
    // itself was not changed) from contracts/column_defaults.json. The contract was exported once
    // from the retired SQLAlchemy models; it is now maintained by hand alongside migrations. Non-nullable value
    // columns whose default is not the CLR default get it from a constructor instead (see
    // EntityDefaults.cs), because EF cannot tell "unset" from an explicit false/0.
    private void ApplySqlAlchemyDefaults()
    {
        ChangeTracker.DetectChanges();
        var now = DateTime.UtcNow;
        foreach (var entry in ChangeTracker.Entries())
        {
            if (entry.State is not (EntityState.Added or EntityState.Modified)
                || !ColumnDefaults.Value.TryGetValue(entry.Metadata.GetTableName()!, out var columns))
            {
                continue;
            }

            foreach (var property in entry.Properties)
            {
                if (!columns.TryGetValue(property.Metadata.GetColumnName(), out var rule))
                {
                    continue;
                }

                if (entry.State == EntityState.Added && rule.Insert is { } insert && IsUnset(property))
                {
                    property.CurrentValue = insert.Resolve(property.Metadata.ClrType, now);
                }
                else if (entry.State == EntityState.Modified && rule.Update is { } update && !property.IsModified)
                {
                    property.CurrentValue = update.Resolve(property.Metadata.ClrType, now);
                }
            }
        }
    }

    private static bool IsUnset(PropertyEntry property) =>
        property.CurrentValue is null || property.CurrentValue is DateTime value && value == default;

    private static IReadOnlyDictionary<string, Dictionary<string, ColumnRule>> LoadColumnDefaults()
    {
        using var stream = typeof(NocIfcDbContext).Assembly
            .GetManifestResourceStream("NocIfc.Infrastructure.column_defaults.json")
            ?? throw new InvalidOperationException("Embedded column_defaults.json is missing.");
        return JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, ColumnRule>>>(
            stream, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
    }

    internal sealed record ColumnRule(DefaultValue? Insert, DefaultValue? Update);

    internal sealed record DefaultValue(string Kind, JsonElement Value)
    {
        public object? Resolve(Type clrType, DateTime now)
        {
            var type = Nullable.GetUnderlyingType(clrType) ?? clrType;
            return Kind switch
            {
                "utcnow" when type == typeof(DateTime) => now,
                "json" when type == typeof(string) => Value.GetString(),
                "value" => Value.ValueKind switch
                {
                    JsonValueKind.String when type == typeof(string) => Value.GetString(),
                    JsonValueKind.True or JsonValueKind.False when type == typeof(bool) => Value.GetBoolean(),
                    JsonValueKind.Number when type == typeof(bool) => Value.GetInt64() != 0,
                    JsonValueKind.Number when type == typeof(int) => Value.GetInt32(),
                    JsonValueKind.Number when type == typeof(long) => Value.GetInt64(),
                    JsonValueKind.Number when type == typeof(double) => Value.GetDouble(),
                    _ => throw Unsupported(type),
                },
                _ => throw Unsupported(type),
            };
        }

        private InvalidOperationException Unsupported(Type type) =>
            new($"Column default {Kind}:{Value} cannot be applied to {type.Name}.");
    }

    private sealed class SqlAlchemyDateTimeConverter() : ValueConverter<DateTime, string>(
        value => Format(value),
        text => Parse(text))
    {
        private static string Format(DateTime value) =>
            value.ToString(SqlAlchemyDateTimeFormat, CultureInfo.InvariantCulture);

        // Stored values are naive UTC; any explicit offset is normalized to UTC.
        private static DateTime Parse(string text) =>
            DateTime.Parse(text, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
    }
}
