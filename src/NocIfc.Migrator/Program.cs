using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NocIfc.Domain.BackupRestore;
using NocIfc.Infrastructure.BackupRestore;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;

// One-shot database tool, run while the API, Worker, and Webhook are stopped (compose runs it before
// they start). Default: migrate (create a new database, adopt an Alembic 20261125_0025 one, or apply
// pending EF migrations), enable WAL, and seed missing defaults.
//   restore <package.nocbackup> --maintenance-confirmed
// installs an encrypted backup offline (the fallback when the UI restore cannot run).
// Exits non-zero on failure so dependent services do not start.
var builder = Host.CreateApplicationBuilder(); // configuration from environment variables only
using var host = builder.Build();
var logger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("NocIfc.Migrator");
var configuration = builder.Configuration;

try
{
    var connections = new SqliteConnectionFactory(
        configuration["DATABASE_URL"] ?? throw new InvalidOperationException("DATABASE_URL is required."));
    return args switch
    {
        [] => Migrate(connections.DatabasePath),
        ["restore", var package] => Restore(connections, package, maintenanceConfirmed: false),
        ["restore", var package, "--maintenance-confirmed"] => Restore(connections, package, maintenanceConfirmed: true),
        _ => throw new ArgumentException("Usage: NocIfc.Migrator [restore <package.nocbackup> --maintenance-confirmed]"),
    };
}
catch (Exception exception)
{
    logger.LogCritical(exception, "Database command failed.");
    return 1;
}

int Migrate(string databasePath)
{
    var created = !File.Exists(databasePath);
    if (created && string.IsNullOrWhiteSpace(configuration["DEFAULT_ADMIN_PASSWORD"]))
    {
        throw new InvalidOperationException("Set DEFAULT_ADMIN_PASSWORD before creating a new database.");
    }
    Directory.CreateDirectory(Path.GetDirectoryName(databasePath)!);

    DatabaseMigrator.Migrate(databasePath, logger);
    if (created && !OperatingSystem.IsWindows())
    {
        File.SetUnixFileMode(databasePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    using var context = NocIfcDbContext.Create(databasePath);
    context.Database.ExecuteSqlRaw("PRAGMA journal_mode=WAL");
    DatabaseSeeder.Seed(context, new SeedOptions(
        configuration["DEFAULT_ADMIN_PASSWORD"],
        configuration["DEFAULT_ADMIN_EMAIL"],
        configuration["DEMO_SEED_DATA"]?.Trim().ToLowerInvariant() is "1" or "true" or "yes" or "on"), logger);

    logger.LogInformation("Database {Path} is at EF migration {Migration}.", databasePath, DatabaseMigrator.LatestMigrationId);
    return 0;
}

int Restore(SqliteConnectionFactory connections, string package, bool maintenanceConfirmed)
{
    if (!maintenanceConfirmed)
    {
        throw new InvalidOperationException(
            "Stop the API, Worker, and Webhook, then rerun with --maintenance-confirmed.");
    }
    var control = new SqliteRestoreMaintenanceControl(connections);
    if (control.GetActiveRestore() is { } pending)
    {
        control.FinishRestore(pending.RestoreId, "error", "UI restore was superseded by the offline restore command.");
    }

    var manager = new SqliteBackupManager(connections, new BackupEncryptionSettings(
        configuration["BACKUP_ENCRYPTION_KEYS"] ?? "",
        configuration["BACKUP_ENCRYPTION_ACTIVE_KEY_ID"] ?? "primary",
        configuration["BACKUP_MAX_BYTES"] ?? "10737418240"),
        host.Services.GetRequiredService<ILogger<SqliteBackupManager>>());
    string stageId;
    using (var stream = File.OpenRead(package))
    {
        stageId = manager.StageUpload(stream).StageId;
    }
    var result = manager.RestoreStagedBackup(stageId, maintenanceConfirmed: true);
    Console.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}
