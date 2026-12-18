using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.BackupRestore;
using NocIfc.Infrastructure.BackupRestore;
using NocIfc.Infrastructure.Logging;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;

// One-shot database tool, run while the API, Worker, and Webhook are stopped (compose runs it before
// they start). Default: migrate (create a new database, adopt an Alembic 20261125_0025 one, or apply
// pending EF migrations), enable WAL, and seed missing defaults.
//   restore <package.nocbackup> --maintenance-confirmed
// installs an encrypted backup offline (the fallback when the UI restore cannot run).
//   rescore-articles --dry-run
//   rescore-articles --apply --maintenance-confirmed
// previews or applies a resumable article score migration while writer hosts are stopped.
// Exits non-zero on failure so dependent services do not start.
SensitiveDataLogSanitizer.InstallConsoleRedaction();
var builder = Host.CreateApplicationBuilder(); // configuration from environment variables only
builder.Logging.ClearProviders();
builder.Logging.AddProvider(new SanitizingConsoleLoggerProvider());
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
        ["rescore-articles", "--dry-run"] => await RescoreDryRun(connections),
        ["rescore-articles", "--apply", "--maintenance-confirmed"] => await RescoreApply(connections),
        ["restore", var package] => Restore(connections, package, maintenanceConfirmed: false),
        ["restore", var package, "--maintenance-confirmed"] => Restore(connections, package, maintenanceConfirmed: true),
        ["restore-worker"] => await RestoreWorker(connections),
        _ => throw new ArgumentException("Usage: NocIfc.Migrator [rescore-articles --dry-run | rescore-articles --apply --maintenance-confirmed | restore <package.nocbackup> --maintenance-confirmed | restore-worker]"),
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

async Task<int> RescoreDryRun(SqliteConnectionFactory connections)
{
    var result = await RescoreCommands(connections).DryRunAsync(CancellationToken.None);
    Console.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}

async Task<int> RescoreApply(SqliteConnectionFactory connections)
{
    var result = await RescoreCommands(connections).ApplyAsync(
        maintenanceConfirmed: true, cancellationToken: CancellationToken.None);
    Console.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
    return result.UnscoredCount == 0 && result.RemainingCount == 0 ? 0 : 2;
}

ArticleRescoreCommands RescoreCommands(SqliteConnectionFactory connections) =>
    new(new SqliteRssIngestionStore(connections), new SqliteRssSettingsStore(connections));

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
    manager.PrepareStagedBackup(stageId);
    var result = manager.RestoreStagedBackup(stageId, maintenanceConfirmed: true);
    Console.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}

async Task<int> RestoreWorker(SqliteConnectionFactory connections)
{
    var manager = new SqliteBackupManager(connections, new BackupEncryptionSettings(
        configuration["BACKUP_ENCRYPTION_KEYS"] ?? "",
        configuration["BACKUP_ENCRYPTION_ACTIVE_KEY_ID"] ?? "primary",
        configuration["BACKUP_MAX_BYTES"] ?? "10737418240"),
        host.Services.GetRequiredService<ILogger<SqliteBackupManager>>());
    var restoreControl = new SqliteRestoreMaintenanceControl(connections);
    await host.StartAsync();
    var stoppingToken = host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping;
    // Sleep until a package is staged or removed; poll only briefly while queued work is blocked.
    // ponytail: the slow recheck covers missed filesystem events (for example network volumes).
    using var wake = new SemaphoreSlim(0, 1);
    void Wake()
    {
        try { wake.Release(); } catch (SemaphoreFullException) { }
    }
    using var watcher = new FileSystemWatcher(manager.StagedDirectory, "stage-*.nocbackup")
    {
        NotifyFilter = NotifyFilters.FileName,
    };
    watcher.Created += (_, _) => Wake();
    watcher.Renamed += (_, _) => Wake();
    watcher.Deleted += (_, _) => Wake();
    watcher.Error += (_, args) =>
    {
        logger.LogWarning(args.GetException(), "Restore preparer file watcher failed; relying on the periodic recheck.");
        Wake();
    };
    watcher.EnableRaisingEvents = true;
    logger.LogInformation("Restore preparer worker started; waiting for staged packages.");
    try
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            while (!stoppingToken.IsCancellationRequested
                && manager.PrepareNextStagedBackup(() => restoreControl.GetActiveRestore() is null))
            {
            }
            var delay = manager.HasPendingStagedBackups() ? TimeSpan.FromSeconds(5) : TimeSpan.FromMinutes(5);
            await wake.WaitAsync(delay, stoppingToken);
        }
    }
    catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
    {
        logger.LogInformation("Restore preparer worker stopping.");
    }
    finally
    {
        await host.StopAsync(CancellationToken.None);
    }
    return 0;
}
