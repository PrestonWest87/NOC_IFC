using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.EntityFramework.Entities;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class EntityFrameworkMigrationTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("noc-ifc-migrate-").FullName;

    public void Dispose() => Directory.Delete(_directory, true);

    [Fact]
    public void FreshDatabaseMatchesAlembicBaselineSchema()
    {
        var path = NewPath();
        Assert.Equal([DatabaseMigrator.LatestMigrationId], DatabaseMigrator.Migrate(path).TakeLast(1));
        var expected = SchemaSnapshot.AlembicBaseline();
        var actual = SchemaSnapshot.Read(path);
        Assert.True(expected.SequenceEqual(actual), SchemaSnapshot.Diff(expected, actual));
    }

    [Fact]
    public void AlembicDatabaseIsAdoptedWithoutSchemaChangesAndIdempotently()
    {
        var path = AlembicDatabase();
        using (var context = NocIfcDbContext.Create(path))
        {
            context.Keywords.Add(new Keyword { Word = "existing", Weight = 42 });
            context.SaveChanges();
        }

        DatabaseMigrator.Migrate(path);
        Assert.Empty(DatabaseMigrator.Migrate(path));

        Assert.Equal(SchemaSnapshot.AlembicBaseline(), SchemaSnapshot.Read(path));
        Assert.Equal(DatabaseMigrator.AdoptedAlembicRevision, Scalar(path, "SELECT version_num FROM alembic_version"));
        Assert.Equal(42L, Scalar(path, "SELECT weight FROM keywords WHERE word = 'existing'"));
        Assert.Equal(DatabaseMigrator.LatestMigrationId, Scalar(path, "SELECT max(MigrationId) FROM __EFMigrationsHistory"));
    }

    [Fact]
    public void RealDatabaseCopyIsAdopted()
    {
        var source = EntityFrameworkSchemaCompatibilityTests.DatabasePath();
        if (source is null || Scalar(source, "SELECT count(*) FROM sqlite_master WHERE name = 'alembic_version'") is 0L)
        {
            return; // No Alembic-managed database available locally.
        }
        var path = NewPath();
        using (var from = new SqliteConnection($"Data Source={source};Mode=ReadOnly;Pooling=False"))
        using (var to = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            from.Open();
            to.Open();
            from.BackupDatabase(to);
        }
        if (Scalar(path, "SELECT count(*) FROM sqlite_master WHERE name = '__EFMigrationsHistory'") is 0L)
        {
            DatabaseMigrator.Migrate(path);
            Assert.Equal(SchemaSnapshot.AlembicBaseline(), SchemaSnapshot.Read(path));
        }
    }

    [Fact]
    public void UnsupportedAlembicRevisionIsRefusedUnchanged()
    {
        var path = AlembicDatabase();
        Execute(path, "UPDATE alembic_version SET version_num = '20261123_0023'");
        var error = Assert.Throws<InvalidOperationException>(() => DatabaseMigrator.Migrate(path));
        Assert.Contains("20261123_0023", error.Message);
        Assert.Equal(0L, Scalar(path, "SELECT count(*) FROM sqlite_master WHERE name = '__EFMigrationsHistory'"));
    }

    [Fact]
    public void AlembicDatabaseWithDifferentSchemaIsRefusedWithDiff()
    {
        var path = AlembicDatabase();
        Execute(path, "ALTER TABLE keywords ADD COLUMN surprise TEXT");
        var error = Assert.Throws<InvalidOperationException>(() => DatabaseMigrator.Migrate(path));
        Assert.Contains("+ column keywords.surprise", error.Message);
        Assert.Equal(0L, Scalar(path, "SELECT count(*) FROM sqlite_master WHERE name = '__EFMigrationsHistory'"));
    }

    [Fact]
    public void UnknownDatabaseIsRefused()
    {
        var path = NewPath();
        Execute(path, "CREATE TABLE something (id INTEGER)");
        Assert.Throws<InvalidOperationException>(() => DatabaseMigrator.Migrate(path));
    }

    [Fact]
    public void SeederCreatesDefaultsOnceAndKeepsOperatorEdits()
    {
        var path = NewPath();
        DatabaseMigrator.Migrate(path);
        var options = new SeedOptions("correct horse", "Admin@Example.com", DemoData: false);
        using (var context = NocIfcDbContext.Create(path))
        {
            DatabaseSeeder.Seed(context, options, NullLogger.Instance);
            var keyword = context.Keywords.Single(k => k.Word == "ransomware");
            keyword.Weight = 5;
            context.SaveChanges();
        }
        using (var context = NocIfcDbContext.Create(path))
        {
            DatabaseSeeder.Seed(context, options with { AdminPassword = "different" }, NullLogger.Instance);
        }

        using var check = NocIfcDbContext.Create(path);
        Assert.Equal(["admin", "analyst", "user-admin", "viewer"], check.Roles.Select(r => r.Name!).OrderBy(n => n).ToArray());
        var admin = check.Users.Single();
        Assert.True(BCrypt.Net.BCrypt.Verify("correct horse", admin.PasswordHash));
        Assert.Equal("admin@example.com", admin.EmailNormalized);
        Assert.NotNull(admin.EmailVerifiedAt);
        Assert.True(admin.IsActive);
        Assert.Equal(70, check.Keywords.Count());
        Assert.Equal(5, check.Keywords.Single(k => k.Word == "ransomware").Weight);
        Assert.Equal(7, check.FeedSources.Count());
        Assert.Equal(1, check.SystemConfigs.Single().PermissionCatalogVersion);
        Assert.Empty(check.HardwareAssets);
    }

    [Fact]
    public void SeederVerifiesEmailLessBootstrapAdminAndResolvesPendingRequests()
    {
        var path = NewPath();
        DatabaseMigrator.Migrate(path);
        using (var context = NocIfcDbContext.Create(path))
        {
            DatabaseSeeder.Seed(context, new SeedOptions("pw", null, false), NullLogger.Instance);
            var admin = context.Users.Single();
            context.EmailChangeRequests.AddRange(
                new EmailChangeRequest { UserId = admin.Id, RequestedEmail = "noc@example.com", RequestedEmailNormalized = "noc@example.com", Status = "pending_review", RequestedAt = DateTime.UtcNow },
                new EmailChangeRequest { UserId = admin.Id, RequestedEmail = "old@example.com", RequestedEmailNormalized = "old@example.com", Status = "pending_verification", RequestedAt = DateTime.UtcNow });
            context.SaveChanges();
        }
        using (var context = NocIfcDbContext.Create(path))
        {
            DatabaseSeeder.Seed(context, new SeedOptions("pw", "NOC@example.com", false), NullLogger.Instance);
        }

        using var check = NocIfcDbContext.Create(path);
        Assert.Equal("noc@example.com", check.Users.Single().EmailNormalized);
        Assert.Equal("completed", check.EmailChangeRequests.Single(r => r.RequestedEmail == "noc@example.com").Status);
        Assert.Equal("denied", check.EmailChangeRequests.Single(r => r.RequestedEmail == "old@example.com").Status);
        Assert.Equal("bootstrap_recovery_email_configured", check.AccountAuditEvents.Single().EventType);
    }

    // A database shaped like one Alembic left at 20261125_0025: the baseline schema plus
    // alembic_version, without EF history.
    private string AlembicDatabase()
    {
        var path = NewPath();
        DatabaseMigrator.Migrate(path);
        Execute(path, "DROP TABLE __EFMigrationsHistory; DROP TABLE IF EXISTS __EFMigrationsLock; "
                      + "CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL, CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)); "
                      + $"INSERT INTO alembic_version VALUES ('{DatabaseMigrator.AdoptedAlembicRevision}');");
        return path;
    }

    private string NewPath() => Path.Combine(_directory, $"{Guid.NewGuid():N}.db");

    private static void Execute(string path, string sql)
    {
        using var connection = new SqliteConnection($"Data Source={path};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static object? Scalar(string path, string sql)
    {
        using var connection = new SqliteConnection($"Data Source={path};Mode=ReadOnly;Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }
}
