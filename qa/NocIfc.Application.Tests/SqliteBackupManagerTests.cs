using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Domain.BackupRestore;
using NocIfc.Infrastructure.BackupRestore;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteBackupManagerTests
{
    private static readonly BackupEncryptionSettings Encryption = new(
        "{\"test-key\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}",
        "test-key",
        "10485760");

    [Fact]
    public void CreatesAndStagesCompressedAuthenticatedFullBackupAndRejectsTamperingDuringPreparation()
    {
        using var workspace = new TemporaryDirectory("nocifc-backup-");
        var databasePath = Path.Combine(workspace.Path, "database.sqlite");
        CreateDatabase(databasePath, includeRestoreTables: false);
        var manager = CreateManager(databasePath);

        var backup = manager.CreateBackup("manual", createdBy: "admin");
        Assert.Equal("manual", backup.Kind);
        Assert.True(backup.SizeBytes > 0);
        Assert.True(backup.SizeBytes < new FileInfo(databasePath).Length);
        Assert.True(manager.GetStatus().EncryptionConfigured);
        using (var download = manager.OpenBackupRead(backup.Id))
        {
            var staged = manager.StageUpload(download);
            Assert.Equal("queued", staged.PreparationState);
            Assert.Null(staged.TableCount);
            Assert.True(manager.PrepareNextStagedBackup());
            var prepared = Assert.Single(manager.ListStagedBackups());
            Assert.Equal("ready", prepared.PreparationState);
            Assert.Equal(TableCount(databasePath), prepared.TableCount);
            Assert.Equal(staged.StageId, Assert.Single(manager.ListStagedBackups()).StageId);
            Assert.Equal(TableCount(databasePath), manager.ValidateStagedBackup(staged.StageId).TableCount);
            var stagedDirectory = Path.Combine(workspace.Path, "backups", "staged");
            Assert.True(File.Exists(Path.Combine(stagedDirectory, Path.ChangeExtension(staged.StageId, ".prepared.sqlite"))));
            manager.DeleteStagedBackup(staged.StageId);
            Assert.Empty(Directory.EnumerateFileSystemEntries(stagedDirectory));
        }

        var backupPath = Path.Combine(workspace.Path, "backups", backup.Filename);
        using (var tamper = new FileStream(backupPath, FileMode.Open, FileAccess.Write, FileShare.None))
        {
            tamper.Position = tamper.Length - 1;
            tamper.WriteByte(0x01);
        }
        using var corrupted = File.OpenRead(backupPath);
        var corruptedStage = manager.StageUpload(corrupted);
        Assert.Equal("queued", corruptedStage.PreparationState);
        Assert.Throws<BackupException>(() => manager.PrepareStagedBackup(corruptedStage.StageId));
        Assert.Equal("error", Assert.Single(manager.ListStagedBackups()).PreparationState);
        manager.DeleteStagedBackup(corruptedStage.StageId);
        manager.DeleteBackup(backup.Id);
        Assert.Empty(manager.ListBackups());
    }

    [Fact]
    public void ReportsActiveBackupOnlyWhileTheBackupLockIsHeld()
    {
        using var workspace = new TemporaryDirectory("nocifc-active-backup-");
        var databasePath = Path.Combine(workspace.Path, "database.sqlite");
        CreateDatabase(databasePath, includeRestoreTables: false);
        var manager = CreateManager(databasePath);
        Assert.Null(manager.GetActiveBackup());

        manager.CreateBackup("manual");
        var backups = Path.Combine(workspace.Path, "backups");
        var marker = Path.Combine(backups, ".backup-active.json");
        Assert.False(File.Exists(marker));
        Assert.Null(manager.GetActiveBackup());

        File.WriteAllText(marker, "{\"kind\":\"scheduled\",\"started_at\":\"2026-12-04T06:00:00Z\"}");
        using (new FileStream(Path.Combine(backups, ".backup.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
        {
            var active = manager.GetActiveBackup();
            Assert.NotNull(active);
            Assert.Equal("scheduled", active.Kind);
            Assert.Equal(new DateTimeOffset(2026, 12, 4, 6, 0, 0, TimeSpan.Zero), active.StartedAt);
        }

        // Lock released with the marker still present: a crashed backup, cleared on read.
        Assert.Null(manager.GetActiveBackup());
        Assert.False(File.Exists(marker));
    }

    [Fact]
    public void RejectsUnsupportedAlembicRevisionDuringPreparation()
    {
        using var workspace = new TemporaryDirectory("nocifc-old-backup-");
        var databasePath = Path.Combine(workspace.Path, "database.sqlite");
        CreateDatabase(databasePath, includeRestoreTables: false, alembicRevision: "20261123_0023");
        var manager = CreateManager(databasePath);
        var backup = manager.CreateBackup("manual");

        using var package = manager.OpenBackupRead(backup.Id);
        var staged = manager.StageUpload(package);
        Assert.Equal("queued", staged.PreparationState);
        var error = Assert.Throws<BackupException>(() => manager.PrepareStagedBackup(staged.StageId));

        Assert.Contains("cannot be migrated", error.Message);
        Assert.Contains("20261123_0023", error.Message);
        Assert.Equal("error", Assert.Single(manager.ListStagedBackups()).PreparationState);
    }

    [Fact]
    public void RestorePreparerKeepsOnlyOnePreparedDatabaseUntilItIsConsumed()
    {
        using var workspace = new TemporaryDirectory("nocifc-preparer-queue-");
        var databasePath = Path.Combine(workspace.Path, "database.sqlite");
        CreateDatabase(databasePath, includeRestoreTables: false);
        var manager = CreateManager(databasePath);
        var backup = manager.CreateBackup("manual");

        StagedBackupEntry StageAgain()
        {
            using var package = manager.OpenBackupRead(backup.Id);
            return manager.StageUpload(package);
        }

        _ = StageAgain();
        _ = StageAgain();
        var stagedDirectory = Path.Combine(workspace.Path, "backups", "staged");

        Assert.Equal(stagedDirectory, manager.StagedDirectory);
        Assert.True(manager.HasPendingStagedBackups());
        Assert.True(manager.PrepareNextStagedBackup());
        Assert.False(manager.HasPendingStagedBackups()); // One ready package blocks the next until it is used or removed.
        Assert.False(manager.PrepareNextStagedBackup());
        Assert.Single(Directory.EnumerateFiles(stagedDirectory, "*.prepared.sqlite"));

        manager.DeleteStagedBackup(manager.ListStagedBackups().Single(item => item.PreparationState == "ready").StageId);
        Assert.True(manager.HasPendingStagedBackups());
        Assert.True(manager.PrepareNextStagedBackup());
        Assert.Single(Directory.EnumerateFiles(stagedDirectory, "*.prepared.sqlite"));

        manager.DeleteStagedBackup(manager.ListStagedBackups().Single().StageId);
        Assert.False(manager.HasPendingStagedBackups());
    }

    [Fact]
    public void StagesKnownLegacyAlembicShapeWithoutChangingSourceDatabase()
    {
        using var workspace = new TemporaryDirectory("nocifc-legacy-backup-");
        var databasePath = Path.Combine(workspace.Path, "database.sqlite");
        CreateDatabase(databasePath, includeRestoreTables: false, alembicRevision: DatabaseMigrator.AdoptedAlembicRevision);
        Execute(databasePath, """
            INSERT INTO crime_incidents (id, severity, is_alert_dispatched) VALUES ('crime-1', 'High', 0);
            CREATE TABLE jms_crime_incidents (id INTEGER PRIMARY KEY, message TEXT);
            INSERT INTO jms_crime_incidents VALUES (1, 'keep this legacy row');
            DROP INDEX ix_crime_incidents_is_alert_dispatched;
            ALTER TABLE crime_incidents DROP COLUMN is_alert_dispatched;
            DROP INDEX ix_node_aliases_node_pattern;
            CREATE UNIQUE INDEX ix_node_aliases_node_pattern ON node_aliases(node_pattern);
            CREATE INDEX ix_node_aliases_is_verified ON node_aliases(is_verified);
            CREATE INDEX ix_node_aliases_mapped_location_name ON node_aliases(mapped_location_name);
            """);
        var manager = CreateManager(databasePath);
        var backup = manager.CreateBackup("manual");

        StagedBackupEntry staged;
        using (var package = manager.OpenBackupRead(backup.Id)) staged = manager.StageUpload(package);

        Assert.Equal(staged.StageId, Assert.Single(manager.ListStagedBackups()).StageId);
        Assert.Equal(TableCount(databasePath), manager.ValidateStagedBackup(staged.StageId).TableCount);
        Assert.Null(Scalar(databasePath,
            "SELECT name FROM pragma_table_info('crime_incidents') WHERE name = 'is_alert_dispatched'"));
        Assert.Equal(1L, Scalar(databasePath,
            "SELECT \"unique\" FROM pragma_index_list('node_aliases') WHERE name = 'ix_node_aliases_node_pattern'"));
        Assert.Equal("keep this legacy row", Scalar(databasePath,
            "SELECT message FROM jms_crime_incidents WHERE id = 1"));

        Assert.True(manager.PrepareNextStagedBackup());
        Assert.Equal("ready", Assert.Single(manager.ListStagedBackups()).PreparationState);
        var restored = manager.RestoreStagedBackup(staged.StageId, maintenanceConfirmed: true);

        Assert.Equal("restored", restored.Status);
        Assert.Equal(0L, Scalar(databasePath,
            "SELECT is_alert_dispatched FROM crime_incidents WHERE id = 'crime-1'"));
        Assert.Equal(0L, Scalar(databasePath,
            "SELECT \"unique\" FROM pragma_index_list('node_aliases') WHERE name = 'ix_node_aliases_node_pattern'"));
        Assert.Equal(1L, Scalar(databasePath,
            "SELECT count(*) FROM pragma_index_list('node_aliases') WHERE name = 'ix_node_aliases_is_verified'"));
        Assert.Equal(1L, Scalar(databasePath,
            "SELECT count(*) FROM pragma_index_list('node_aliases') WHERE name = 'ix_node_aliases_mapped_location_name'"));
        Assert.Equal("keep this legacy row", Scalar(databasePath,
            "SELECT message FROM jms_crime_incidents WHERE id = 1"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData(DatabaseMigrator.AdoptedAlembicRevision)]
    public void RestoreValidatesSchemaInvalidatesCredentialsAndCreatesSafetyBackup(string? alembicRevision)
    {
        using var workspace = new TemporaryDirectory("nocifc-restore-");
        var databasePath = Path.Combine(workspace.Path, "database.sqlite");
        CreateDatabase(databasePath, includeRestoreTables: true, alembicRevision);
        var manager = CreateManager(databasePath);
        var backup = manager.CreateBackup("manual", createdBy: "admin");
        using (var live = CreateConnection(databasePath))
        {
            using var update = live.CreateCommand();
            update.CommandText = "UPDATE keywords SET weight = 2 WHERE word = 'snapshot-marker'";
            update.ExecuteNonQuery();
        }
        StagedBackupEntry staged;
        using (var package = manager.OpenBackupRead(backup.Id)) staged = manager.StageUpload(package);
        manager.PrepareStagedBackup(staged.StageId);
        var preparedStage = Assert.Single(manager.ListStagedBackups());
        var preparedDatabase = Path.Combine(workspace.Path, "backups", "staged", Path.ChangeExtension(staged.StageId, ".prepared.sqlite"));
        Assert.Null(Scalar(preparedDatabase, "SELECT session_token FROM users WHERE id = 1"));
        Assert.Equal(0L, Scalar(preparedDatabase, "SELECT COUNT(*) FROM user_sessions"));
        Assert.NotNull(Scalar(preparedDatabase, "SELECT revoked_at FROM registration_invites WHERE id = 1"));
        if (alembicRevision is null)
        {
            Assert.NotNull(Scalar(preparedDatabase,
                "SELECT consumed_at FROM microsoft_sso_flows WHERE code_hash = lower(hex(zeroblob(32)))"));
        }

        var progress = new List<(string Message, int Percent)>();
        var result = manager.RestoreStagedBackup(staged.StageId, maintenanceConfirmed: true,
            (message, percent) => progress.Add((message, percent)));

        Assert.Equal("restored", result.Status);
        Assert.NotEmpty(progress);
        Assert.Equal(progress.OrderBy(item => item.Percent).Select(item => item.Percent),
            progress.Select(item => item.Percent));
        Assert.Contains(progress, item => item.Message.Contains("safety backup", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(progress, item => item.Message.Contains("SQLite pages", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(progress, item => item.Message.Contains("compressing and hashing", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(progress, item => item.Message.Contains("encrypting the compressed archive", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(preparedStage.TableCount, result.TableCount); // tables in the package, before migration
        Assert.False(result.ModelRestored);
        Assert.NotNull(result.PreRestoreBackup);
        Assert.Equal(1, result.StagedPackagesCleared);
        Assert.Empty(manager.ListStagedBackups());
        Assert.Equal(1L, Scalar(databasePath, "SELECT weight FROM keywords WHERE word = 'snapshot-marker'"));
        Assert.Equal(DatabaseMigrator.LatestMigrationId, Scalar(databasePath, "SELECT max(MigrationId) FROM __EFMigrationsHistory"));
        if (alembicRevision is not null)
        {
            // FR-019: a Python-era package's users.role administrator becomes a system.admin assignment.
            Assert.Equal("system.admin", Scalar(databasePath,
                "SELECT rp.permission_id FROM user_roles ur JOIN role_permissions rp ON rp.role_id = ur.role_id WHERE ur.user_id = 1"));
        }
        Assert.Null(Scalar(databasePath, "SELECT session_token FROM users WHERE id = 1"));
        Assert.Equal(0, Convert.ToInt32(Scalar(databasePath, "SELECT COUNT(*) FROM user_sessions")));
        Assert.NotNull(Scalar(databasePath, "SELECT revoked_at FROM registration_invites WHERE id = 1"));
        Assert.NotNull(Scalar(databasePath, "SELECT used_at FROM password_reset_tokens WHERE id = 1"));
        Assert.Equal("invalidated", Scalar(databasePath, "SELECT status FROM email_change_requests WHERE id = 1"));
        if (alembicRevision is null)
        {
            Assert.NotNull(Scalar(databasePath,
                "SELECT consumed_at FROM microsoft_sso_flows WHERE code_hash = lower(hex(zeroblob(32)))"));
        }
        Assert.Contains(manager.ListBackups(), item => item.Kind == "pre-restore");
        Assert.Empty(Directory.EnumerateFiles(workspace.Path, "*.restore-tmp"));
        Assert.Empty(Directory.EnumerateFiles(workspace.Path, "*.rollback-tmp*"));
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(workspace.Path, "backups", "staged")));
    }

    private static SqliteBackupManager CreateManager(string databasePath) =>
        new(new SqliteConnectionFactory($"sqlite:///{databasePath}"), Encryption,
            NullLogger<SqliteBackupManager>.Instance);

    // A real migrated database. With alembicRevision set it is shaped like a Python-era database
    // (Alembic history instead of EF history), as found in backups taken before the EF cut-over.
    private static void CreateDatabase(string path, bool includeRestoreTables, string? alembicRevision = null)
    {
        if (alembicRevision is null) DatabaseMigrator.Migrate(path);
        else TestDatabases.CreateBaseline(path);
        using var connection = CreateConnection(path);
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO keywords (word, weight) VALUES ('snapshot-marker', 1);"
            + (includeRestoreTables
                ? """
                  INSERT INTO users (id, username, session_token, account_type, is_active, created_at)
                      VALUES (1, 'restored', 'restored-session', 'individual', 1, '2026-11-30 00:00:00.000000');
                  INSERT INTO user_sessions (id, user_id, token, created_at) VALUES (1, 1, 'hash', '2026-11-30 00:00:00.000000');
                  INSERT INTO registration_invites (id, username, role, token_hash, created_by, created_at, expires_at, email, email_normalized, account_type)
                      VALUES (1, 'invitee', 'analyst', 'hash', 'admin', '2026-11-30 00:00:00.000000', '2026-12-30 00:00:00.000000', 'i@example.com', 'i@example.com', 'individual');
                  INSERT INTO password_reset_requests (id, user_id, identifier_hash, status, requested_at)
                      VALUES (1, 1, 'hash', 'approved', '2026-11-30 00:00:00.000000');
                  INSERT INTO password_reset_tokens (id, request_id, user_id, token_hash, created_at, expires_at)
                      VALUES (1, 1, 1, 'hash', '2026-11-30 00:00:00.000000', '2026-12-30 00:00:00.000000');
                  INSERT INTO email_change_requests (id, user_id, requested_email, requested_email_normalized, status, requested_at, verification_token_hash, verification_expires_at)
                      VALUES (1, 1, 'n@example.com', 'n@example.com', 'pending_verification', '2026-11-30 00:00:00.000000', 'token', '2026-11-30 00:00:00.000000');
                  """
                : "")
            + (alembicRevision is null && includeRestoreTables
                ? """
                  INSERT INTO microsoft_sso_flows
                      (code_hash, binding_hash, tenant_id, object_id, created_at, expires_at, failed_link_attempts)
                  VALUES (lower(hex(zeroblob(32))), lower(hex(zeroblob(32))),
                          '11111111-1111-4111-8111-111111111111',
                          '22222222-2222-4222-8222-222222222222',
                          '2026-11-30 00:00:00.000000', '2026-12-30 00:00:00.000000', 0);
                  """
                : "")
            + (alembicRevision is null
                ? ""
                // A Python-era package keeps its administrator in users.role, which the RBAC conversion requires.
                : (includeRestoreTables ? "UPDATE users SET role = 'admin' WHERE id = 1; " : "")
                  + "DROP TABLE __EFMigrationsHistory; DROP TABLE IF EXISTS __EFMigrationsLock; "
                  + "CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL, CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)); "
                  + "INSERT INTO alembic_version VALUES ($revision);");
        command.Parameters.AddWithValue("$revision", alembicRevision ?? "");
        command.ExecuteNonQuery();
    }

    private static void Execute(string path, string sql)
    {
        using var connection = CreateConnection(path);
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static int TableCount(string path) =>
        Convert.ToInt32(Scalar(path, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"));

    private static SqliteConnection CreateConnection(string path)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString());
        connection.Open();
        return connection;
    }

    private static object? Scalar(string databasePath, string query)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWrite,
            Pooling = false,
        }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = query;
        var result = command.ExecuteScalar();
        return result is DBNull ? null : result;
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        public string Path { get; }

        public TemporaryDirectory(string prefix) => Path = Directory.CreateTempSubdirectory(prefix).FullName;

        public void Dispose() => Directory.Delete(Path, true);
    }
}
