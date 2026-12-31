using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using NocIfc.Application.Abstractions.BackupRestore;
using NocIfc.Domain.BackupRestore;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;

namespace NocIfc.Infrastructure.BackupRestore;

public sealed class SqliteBackupManager(
    SqliteConnectionFactory connections,
    BackupEncryptionSettings configuration,
    ILogger<SqliteBackupManager> logger) : IBackupManager
{
    private const int FormatVersion = 1;
    private const int ManifestFormatVersion = 2;
    private const int ChunkSize = 1024 * 1024;
    private const int SqliteBackupPageBatchSize = 1024;
    private const long IoProgressLogInterval = 256L * 1024 * 1024;
    private const int TagSize = 16;
    private const int MaxHeaderBytes = 16 * 1024;
    private const int MaxManifestBytes = 1024 * 1024;
    private const long DefaultMaxBytes = 10L * 1024 * 1024 * 1024;
    private const long HardMaxBytes = 100L * 1024 * 1024 * 1024;
    private const string Magic = "NOCIFCBK";
    private const string ScheduledPolicy = "Sunday at 00:00 America/Chicago; retain the latest three scheduled backups.";
    private static readonly byte[] MagicBytes = Encoding.ASCII.GetBytes(Magic);
    private static readonly Regex BackupNamePattern = new(
        @"^noc-ifc-(manual|pre-restore|scheduled)-(\d{8}T\d{6}Z)-([0-9a-f]{32})\.nocbackup$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex StagedNamePattern = new(
        @"^stage-([0-9a-f]{32})\.nocbackup$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex KeyIdPattern = new(
        @"^[A-Za-z0-9_.-]{1,64}$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex Sha256Pattern = new(
        @"^[0-9a-f]{64}$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public BackupStatus GetStatus() => new(TryGetEncryptionKeys(out _), GetMaxBytes(), ScheduledPolicy);

    public ActiveBackup? GetActiveBackup()
    {
        var root = BackupDirectory();
        var path = Path.Combine(root, ActiveBackupMarker.FileName);
        if (!File.Exists(path)) return null;
        try
        {
            // A free lock means the marker's process died mid-backup: clear it rather than report a phantom backup.
            using (var probe = new FileStream(Path.Combine(root, ".backup.lock"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                File.Delete(path);
                return null;
            }
        }
        catch (FileNotFoundException) { File.Delete(path); return null; }
        catch (IOException) { /* Lock held: the backup is running. */ }
        try
        {
            using var marker = JsonDocument.Parse(File.ReadAllText(path));
            var kind = marker.RootElement.GetProperty("kind").GetString() ?? "backup";
            var startedAt = marker.RootElement.TryGetProperty("started_at", out var started) && started.TryGetDateTimeOffset(out var value) ? value : (DateTimeOffset?)null;
            return new ActiveBackup(kind, startedAt);
        }
        catch (Exception exception) when (exception is IOException or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            // Finished (deleted) or still being written between the checks.
            return File.Exists(path) ? new ActiveBackup("backup", null) : null;
        }
    }

    /// <summary>Cross-process "backup running" marker in the backup directory, removed when disposed.</summary>
    private sealed class ActiveBackupMarker(string path) : IDisposable
    {
        public const string FileName = ".backup-active.json";

        public static ActiveBackupMarker Write(string root, string kind)
        {
            var path = Path.Combine(root, FileName);
            File.WriteAllText(path, JsonSerializer.Serialize(new { kind, started_at = DateTimeOffset.UtcNow }));
            return new ActiveBackupMarker(path);
        }

        public void Dispose()
        {
            try { File.Delete(path); } catch (IOException) { /* A stale marker is cleared by the next status read. */ }
        }
    }

    public BackupEntry CreateBackup(string kind, string? reason = null, string? createdBy = null) =>
        CreateBackupInternal(kind, reason, createdBy, reportProgress: null);

    private BackupEntry CreateBackupInternal(
        string kind,
        string? reason,
        string? createdBy,
        Action<string, int>? reportProgress)
    {
        if (kind is not ("manual" or "scheduled"))
        {
            throw new BackupException("Backup kind must be 'manual' or 'scheduled'.");
        }
        var keys = GetEncryptionKeys();
        var maxBytes = GetMaxBytes();
        var backupId = Guid.NewGuid().ToString("N");
        var timer = Stopwatch.StartNew();
        var root = EnsureDirectory(BackupDirectory());
        using var backupLock = AcquireLock(root);
        var category = reason == "pre-restore safety snapshot" ? "pre-restore" : kind;
        // Disposed before the lock, so a marker without a held lock can only be left by a crashed process.
        using var activeMarker = ActiveBackupMarker.Write(root, category);
        using var workspace = TemporaryWorkspace.Create("noc-ifc-backup-");
        var snapshotPath = Path.Combine(workspace.Path, "database.sqlite");
        logger.LogInformation(
            "Backup creation started backup_id={BackupId} kind={Kind} max_bytes={MaxBytes} source_bytes={SourceBytes}",
            backupId, kind, maxBytes,
            File.Exists(connections.DatabasePath) ? new FileInfo(connections.DatabasePath).Length : 0);
        var snapshotCopyPercent = 0;
        Action<long, long>? reportSnapshotCopyProgress = reportProgress is null
            ? null
            : (completed, total) =>
            {
                snapshotCopyPercent = total <= 0 ? 100 : (int)Math.Clamp(completed * 100d / total, 0, 100);
                reportProgress(
                    $"Pre-restore safety backup: copied {completed:N0} of {total:N0} SQLite pages.",
                    46 + (int)Math.Clamp(snapshotCopyPercent * 13d / 100, 0, 13));
            };
        reportProgress?.Invoke("Pre-restore safety backup: copying SQLite pages.", 46);
        var database = CreateSqliteSnapshot(
            snapshotPath,
            backupId,
            reportSnapshotCopyProgress,
            reportProgress is null
                ? null
                : () => reportProgress(
                    $"Pre-restore safety backup: SQLite page copy at {snapshotCopyPercent}%.",
                    46 + (int)Math.Clamp(snapshotCopyPercent * 13d / 100, 0, 13)),
            reportProgress is null
                ? null
                : () => reportProgress("Pre-restore safety backup: checking snapshot integrity.", 60));
        if (database.SizeBytes > maxBytes)
        {
            throw new BackupException("The SQLite database exceeds BACKUP_MAX_BYTES.");
        }
        logger.LogInformation("Backup snapshot ready backup_id={BackupId} database_bytes={DatabaseBytes} table_count={TableCount}",
            backupId, database.SizeBytes, database.TableCount);
        reportProgress?.Invoke("Pre-restore safety backup: snapshot verified; compressing and hashing it.", 60);
        var createdAt = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        var manifest = new BackupManifest(
            ManifestFormatVersion,
            createdAt,
            kind,
            category,
            Truncate(reason, 200),
            Truncate(createdBy, 128),
            new BackupFileManifest("ok", database.Tables, database.TableCount,
                database.SizeBytes, database.Sha256, "database.sqlite"),
            null);
        var archivePath = Path.Combine(workspace.Path, "payload.zip");
        var archiveTimer = Stopwatch.StartNew();
        try
        {
            manifest = CreateArchive(snapshotPath, archivePath, manifest, backupId, reportProgress is null
                ? null
                : (completed, total) => reportProgress(
                    "Pre-restore safety backup: compressing and hashing the database.",
                    60 + (total <= 0 ? 0 : (int)Math.Clamp(completed * 13d / total, 0, 13))));
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Backup archive creation failed backup_id={BackupId} elapsed_ms={ElapsedMs}",
                backupId, archiveTimer.ElapsedMilliseconds);
            throw;
        }
        if (new FileInfo(archivePath).Length > maxBytes)
        {
            logger.LogWarning("Backup archive exceeds size limit backup_id={BackupId} archive_bytes={ArchiveBytes} max_bytes={MaxBytes}",
                backupId, new FileInfo(archivePath).Length, maxBytes);
            throw new BackupException("The full backup archive exceeds BACKUP_MAX_BYTES.");
        }

        var filename = BackupFilename(category, createdAt, backupId);
        var finalPath = Path.Combine(root, filename);
        var partialPath = Path.Combine(root, $".{filename}.{Guid.NewGuid():N}.part");
        try
        {
            long encryptedSize;
            var encryptionTimer = Stopwatch.StartNew();
            reportProgress?.Invoke("Pre-restore safety backup: encrypting the compressed archive.", 74);
            try
            {
                encryptedSize = EncryptFile(archivePath, partialPath, maxBytes, keys, backupId,
                    reportProgress is null
                        ? null
                        : (completed, total) => reportProgress(
                            "Pre-restore safety backup: encrypting the compressed archive.",
                            74 + (total <= 0 ? 0 : (int)Math.Clamp(completed * 8d / total, 0, 8))));
            }
            catch (Exception exception)
            {
                logger.LogError(exception, "Backup encryption failed backup_id={BackupId} archive_bytes={ArchiveBytes} elapsed_ms={ElapsedMs}",
                    backupId, new FileInfo(archivePath).Length, encryptionTimer.ElapsedMilliseconds);
                throw;
            }
            var publishTimer = Stopwatch.StartNew();
            File.Move(partialPath, finalPath);
            SetPrivateFile(finalPath);
            reportProgress?.Invoke("Pre-restore safety backup published.", 83);
            logger.LogInformation("Backup package published backup_id={BackupId} filename={Filename} encrypted_bytes={EncryptedBytes} elapsed_ms={ElapsedMs}",
                backupId, filename, encryptedSize, publishTimer.ElapsedMilliseconds);
            if (kind == "scheduled") PruneScheduled(root, 3);
            logger.LogInformation(
                "Backup creation completed backup_id={BackupId} kind={Kind} database_bytes={DatabaseBytes} archive_bytes={ArchiveBytes} encrypted_bytes={EncryptedBytes} table_count={TableCount} elapsed_ms={ElapsedMs}",
                backupId, kind, database.SizeBytes, new FileInfo(archivePath).Length, encryptedSize,
                database.TableCount, timer.ElapsedMilliseconds);
            return new BackupEntry(
                filename, filename, category, createdAt, new FileInfo(finalPath).Length,
                database.TableCount, false, manifest.Reason, encryptedSize);
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Backup creation failed backup_id={BackupId} kind={Kind} elapsed_ms={ElapsedMs}",
                backupId, kind, timer.ElapsedMilliseconds);
            throw;
        }
        finally
        {
            File.Delete(partialPath);
        }
    }

    public IReadOnlyList<BackupEntry> ListBackups()
    {
        var root = EnsureDirectory(BackupDirectory());
        return Directory.EnumerateFiles(root, "noc-ifc-*.nocbackup", SearchOption.TopDirectoryOnly)
            .Select(path => TryBackupRecord(path))
            .Where(record => record is not null)
            .Cast<BackupEntry>()
            .OrderByDescending(record => record.CreatedAt, StringComparer.Ordinal)
            .ToArray();
    }

    public FileStream OpenBackupRead(string backupId)
    {
        var path = GetBackupPath(backupId);
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024, FileOptions.SequentialScan);
    }

    public void DeleteBackup(string backupId)
    {
        var path = GetBackupPath(backupId);
        var kind = BackupNamePattern.Match(Path.GetFileName(path)).Groups[1].Value;
        if (kind == "scheduled")
        {
            throw new BackupException("Scheduled backups are managed by the three-backup retention policy.");
        }
        File.Delete(path);
    }

    public StagedBackupEntry StageUpload(Stream source, string? operationId = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        _ = GetEncryptionKeys();
        var maxBytes = GetMaxBytes();
        var root = EnsureDirectory(Path.Combine(BackupDirectory(), "staged"));
        var temporary = Path.Combine(root, $".upload-{Guid.NewGuid():N}.part");
        var stagedPath = Path.Combine(root, $"stage-{Guid.NewGuid():N}.nocbackup");
        var stageId = Path.GetFileName(stagedPath);
        var uploadId = operationId ?? stageId;
        var timer = Stopwatch.StartNew();
        logger.LogInformation(
            "Backup upload staging started upload_id={UploadId} stage_id={StageId} max_bytes={MaxBytes}",
            uploadId, stageId, maxBytes);
        try
        {
            long size = 0;
            var nextProgressLog = IoProgressLogInterval;
            var uploadTimer = Stopwatch.StartNew();
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024))
            {
                SetPrivateFile(temporary);
                var buffer = new byte[1024 * 1024];
                while (true)
                {
                    var read = source.Read(buffer, 0, buffer.Length);
                    if (read == 0) break;
                    size += read;
                    if (size > maxBytes) throw new BackupException("The uploaded backup exceeds BACKUP_MAX_BYTES.");
                    output.Write(buffer, 0, read);
                    if (size >= nextProgressLog)
                    {
                        LogIoProgress("upload_receive", uploadId, size, null, uploadTimer);
                        nextProgressLog += IoProgressLogInterval;
                    }
                }
                output.Flush(true);
            }
            if (size == 0) throw new BackupException("The uploaded backup is empty.");
            logger.LogInformation(
                "Backup upload received upload_id={UploadId} stage_id={StageId} file_bytes={FileBytes} elapsed_ms={ElapsedMs} mib_per_second={MiBPerSecond}",
                uploadId, stageId, size, uploadTimer.ElapsedMilliseconds, ThroughputMiBPerSecond(size, uploadTimer));
            var finalizeTimer = Stopwatch.StartNew();
            var createdAt = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
            WritePreparedInfo(stagedPath, new PreparedStage(
                createdAt, null, null, "queued", "Waiting for the restore preparer.", 0, null));
            File.Move(temporary, stagedPath);
            SetPrivateFile(stagedPath);
            logger.LogInformation(
                "Backup package queued for preparation upload_id={UploadId} stage_id={StageId} encrypted_bytes={EncryptedBytes} finalize_ms={FinalizeMs} total_ms={TotalMs}",
                uploadId, stageId, size,
                finalizeTimer.ElapsedMilliseconds, timer.ElapsedMilliseconds);
            return new StagedBackupEntry(
                stageId,
                createdAt,
                size,
                PreparationState: "queued",
                PreparationMessage: "Waiting for the restore preparer.",
                PreparationPercent: 0);
        }
        catch (Exception exception)
        {
            logger.LogError(exception,
                "Backup upload staging failed upload_id={UploadId} stage_id={StageId} received_bytes={ReceivedBytes} elapsed_ms={ElapsedMs}",
                uploadId, stageId, new FileInfo(temporary).Exists ? new FileInfo(temporary).Length : 0,
                timer.ElapsedMilliseconds);
            File.Delete(stagedPath);
            DeletePrepared(stagedPath);
            throw;
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    public void PrepareStagedBackup(string stageId)
    {
        var stagedPath = GetStagedBackupPath(stageId);
        using var backupLock = AcquireLock(BackupDirectory());
        var current = ReadPreparedInfo(stagedPath);
        if (current?.State == "ready" && current.CredentialsInvalidated is not null
            && IsRegularFile(PreparedDatabasePath(stagedPath))) return;
        try
        {
            PrepareStagedDatabase(stagedPath, stagedPath, GetMaxBytes(), stageId);
        }
        catch (Exception exception)
        {
            WritePreparationFailure(stagedPath, exception);
            throw;
        }
    }

    public async Task WaitForBackupOperationsIdleAsync(string operationId, CancellationToken cancellationToken)
    {
        var timer = Stopwatch.StartNew();
        var nextHeartbeat = DateTimeOffset.UtcNow.AddSeconds(10);
        logger.LogInformation("Waiting for backup/preparation file operations to finish operation_id={OperationId}", operationId);
        while (true)
        {
            using (var lease = TryAcquireBackupLock(BackupDirectory()))
            {
                if (lease is not null)
                {
                    logger.LogInformation("Backup/preparation file operations are idle operation_id={OperationId} elapsed_ms={ElapsedMs}",
                        operationId, timer.ElapsedMilliseconds);
                    return;
                }
            }
            if (DateTimeOffset.UtcNow >= nextHeartbeat)
            {
                logger.LogInformation("Still waiting for backup/preparation file operations operation_id={OperationId} elapsed_ms={ElapsedMs}",
                    operationId, timer.ElapsedMilliseconds);
                nextHeartbeat = DateTimeOffset.UtcNow.AddSeconds(10);
            }
            await Task.Delay(TimeSpan.FromMilliseconds(250), cancellationToken);
        }
    }

    public string StagedDirectory => EnsureDirectory(Path.Combine(BackupDirectory(), "staged"));

    // True when a staged package still needs the preparer (it may be waiting for the backup lock or
    // for an active restore to finish). Only one package is prepared ahead at a time.
    public bool HasPendingStagedBackups() => PendingStagedPaths().Count > 0;

    public bool PrepareNextStagedBackup(Func<bool>? workAllowed = null)
    {
        foreach (var stagedPath in PendingStagedPaths())
        {
            using var backupLock = TryAcquireBackupLock(BackupDirectory());
            if (backupLock is null) return false;
            if (workAllowed is not null && !workAllowed()) return false;
            var stageId = Path.GetFileName(stagedPath);
            try
            {
                PrepareStagedDatabase(stagedPath, stagedPath, GetMaxBytes(), stageId);
            }
            catch (Exception exception)
            {
                WritePreparationFailure(stagedPath, exception);
                logger.LogError(exception, "Restore preparation worker failed stage_id={StageId}", stageId);
            }
            return true;
        }
        return false;
    }

    private IReadOnlyList<string> PendingStagedPaths()
    {
        var stagedPaths = Directory.EnumerateFiles(StagedDirectory, "stage-*.nocbackup", SearchOption.TopDirectoryOnly)
            .Where(path => IsRegularFile(path) && StagedNamePattern.IsMatch(Path.GetFileName(path)))
            .OrderBy(path => File.GetLastWriteTimeUtc(path))
            .ToArray();
        bool IsReady(string path) => ReadPreparedInfo(path) is { State: "ready", CredentialsInvalidated: not null }
            && IsRegularFile(PreparedDatabasePath(path));
        if (stagedPaths.Any(IsReady)) return [];
        return stagedPaths.Where(path => ReadPreparedInfo(path)?.State != "error").ToArray();
    }

    public IReadOnlyList<StagedBackupEntry> ListStagedBackups()
    {
        var directory = EnsureDirectory(Path.Combine(BackupDirectory(), "staged"));
        var stagedPaths = Directory.EnumerateFiles(directory, "stage-*.nocbackup", SearchOption.TopDirectoryOnly)
            .Where(path => IsRegularFile(path) && StagedNamePattern.IsMatch(Path.GetFileName(path)))
            .ToArray();
        var preparedStageExists = stagedPaths.Any(path => ReadPreparedInfo(path) is { State: "ready", CredentialsInvalidated: not null }
            && IsRegularFile(PreparedDatabasePath(path)));
        return stagedPaths
            .Select(path =>
            {
                var info = new FileInfo(path);
                var preparation = ReadPreparedInfo(path);
                var preparedDatabaseExists = IsRegularFile(PreparedDatabasePath(path));
                var state = preparation?.State ?? "queued";
                var message = preparation?.Message ?? "Waiting for the restore preparer.";
                if (state == "ready" && (!preparedDatabaseExists || preparation?.CredentialsInvalidated is null))
                {
                    state = "queued";
                    message = "Prepared database must be refreshed; waiting for the restore preparer.";
                }
                else if (state == "queued" && preparedStageExists)
                {
                    message = "Waiting for the current prepared backup to be restored or removed.";
                }
                return new StagedBackupEntry(
                    info.Name,
                    info.LastWriteTimeUtc.ToString("O", CultureInfo.InvariantCulture),
                    info.Length,
                    state == "ready" ? preparation?.TableCount : null,
                    state == "ready" ? preparation?.ModelIncluded : null,
                    state,
                    message,
                    state == "ready" ? 100 : preparation?.State == "ready" ? 0 : preparation?.Percent ?? 0,
                    preparation?.Error);
            })
            .Where(entry => entry is not null)
            .Cast<StagedBackupEntry>()
            .OrderByDescending(entry => entry.CreatedAt, StringComparer.Ordinal)
            .ToArray();
    }

    public void DeleteStagedBackup(string stageId)
    {
        var path = GetStagedBackupPath(stageId);
        using var backupLock = AcquireLock(BackupDirectory());
        File.Delete(path);
        DeletePrepared(path);
    }

    public BackupValidationResult ValidateStagedBackup(string stageId)
    {
        var timer = Stopwatch.StartNew();
        logger.LogInformation("Staged backup validation started stage_id={StageId}", stageId);
        using var package = ValidatePackage(GetStagedBackupPath(stageId), GetMaxBytes(), operationId: stageId);
        logger.LogInformation(
            "Staged backup validation completed stage_id={StageId} package_bytes={PackageBytes} database_bytes={DatabaseBytes} table_count={TableCount} elapsed_ms={ElapsedMs}",
            stageId, package.Summary.EncryptedSizeBytes, package.Summary.DatabaseSizeBytes,
            package.Summary.TableCount, timer.ElapsedMilliseconds);
        return package.Summary;
    }

    public BackupRestoreResult RestoreStagedBackup(
        string stageId,
        bool maintenanceConfirmed,
        Action<string, int>? reportProgress = null)
    {
        if (!maintenanceConfirmed)
        {
            throw new BackupException("Restore requires maintenance mode with database writers stopped.");
        }
        var progressSync = new object();
        var lastReportedPercent = -1;
        void ReportProgress(string message, int percent)
        {
            if (reportProgress is null) return;
            lock (progressSync)
            {
                percent = Math.Clamp(percent, 0, 100);
                if (percent < lastReportedPercent) return;
                lastReportedPercent = percent;
                reportProgress(message, percent);
            }
        }

        var stagedPath = GetStagedBackupPath(stageId);
        var preparedPath = PreparedDatabasePath(stagedPath);
        var livePath = connections.DatabasePath;
        var hadDatabase = File.Exists(livePath);
        var totalTimer = Stopwatch.StartNew();
        logger.LogInformation(
            "Restore started stage_id={StageId} prepared_exists={PreparedExists} prepared_bytes={PreparedBytes} live_database_exists={LiveDatabaseExists} live_database_bytes={LiveDatabaseBytes}",
            stageId, IsRegularFile(preparedPath), IsRegularFile(preparedPath) ? new FileInfo(preparedPath).Length : 0,
            hadDatabase, hadDatabase ? new FileInfo(livePath).Length : 0);
        var prepared = ReadPreparedInfo(stagedPath);
        if (prepared is null || prepared.State != "ready" || prepared.TableCount is null
            || prepared.CredentialsInvalidated is null
            || !IsRegularFile(preparedPath))
        {
            var detail = prepared?.Error ?? prepared?.Message ?? "The restore preparer has not completed this backup yet.";
            logger.LogWarning("Restore refused because staged database is not ready stage_id={StageId} preparation_state={PreparationState} prepared_exists={PreparedExists} detail={Detail}",
                stageId, prepared?.State ?? "missing", IsRegularFile(preparedPath), detail);
            throw new BackupException(detail);
        }
        ReportProgress(hadDatabase
            ? "Creating a pre-restore safety backup in the API."
            : "No existing database; preparing the restore.", 45);

        var parent = Path.GetDirectoryName(livePath)!;
        EnsureDirectory(parent);
        BackupEntry? safety = null;
        if (hadDatabase)
        {
            logger.LogInformation("Pre-restore safety backup started stage_id={StageId}", stageId);
            safety = CreateBackupInternal("manual", "pre-restore safety snapshot", "ui-restore",
                reportProgress is null ? null : ReportProgress);
            logger.LogInformation("Pre-restore safety backup completed stage_id={StageId} backup_id={BackupId} encrypted_bytes={EncryptedBytes}",
                stageId, safety.Id, safety.SizeBytes);
        }
        ReportProgress("Installing the restored database.", 85);

        using var backupLock = AcquireLock(EnsureDirectory(BackupDirectory()));
        // Writers are quiesced, so the live database and its sidecars are moved aside (renames, not
        // copies) and moved back if installation fails. Staging lives under the data directory, so the
        // prepared database is normally installed by a same-filesystem rename as well.
        var rollbackStem = Path.Combine(parent, $".{Path.GetFileName(livePath)}.{Guid.NewGuid():N}.rollback-tmp");
        var movedAside = new List<(string Live, string Aside)>();
        var installed = false;
        var installTimer = Stopwatch.StartNew();
        logger.LogInformation("Restore installation started stage_id={StageId} live_database_exists={LiveDatabaseExists} prepared_database_bytes={PreparedDatabaseBytes}",
            stageId, hadDatabase, new FileInfo(preparedPath).Length);
        try
        {
            foreach (var suffix in new[] { "", "-wal", "-shm", "-journal" })
            {
                if (!File.Exists(livePath + suffix)) continue;
                var sidecarBytes = new FileInfo(livePath + suffix).Length;
                File.Move(livePath + suffix, rollbackStem + suffix);
                movedAside.Add((livePath + suffix, rollbackStem + suffix));
                logger.LogInformation(
                    "Restore moved previous database file aside stage_id={StageId} file_kind={FileKind} bytes={Bytes}",
                    stageId, string.IsNullOrEmpty(suffix) ? "database" : suffix.TrimStart('-'), sidecarBytes);
            }
            File.Move(preparedPath, livePath);
            installed = true;
            SetPrivateFile(livePath);
            logger.LogInformation(
                "Prepared database installed stage_id={StageId} database_bytes={DatabaseBytes} elapsed_ms={ElapsedMs}",
                stageId, new FileInfo(livePath).Length, installTimer.ElapsedMilliseconds);
        }
        catch (Exception exception)
        {
            logger.LogError(exception,
                "Restore installation failed stage_id={StageId} installed={Installed} files_moved_aside={MovedAsideCount} elapsed_ms={ElapsedMs}; attempting rollback",
                stageId, installed, movedAside.Count, installTimer.ElapsedMilliseconds);
            if (installed)
            {
                File.Delete(livePath);
                RemoveSidecars(livePath);
            }
            foreach (var (live, aside) in Enumerable.Reverse(movedAside)) File.Move(aside, live, true);
            logger.LogWarning("Restore rollback completed stage_id={StageId} files_restored={FilesRestored} elapsed_ms={ElapsedMs}",
                stageId, movedAside.Count, installTimer.ElapsedMilliseconds);
            throw new BackupException(movedAside.Count > 0 || installed
                ? "Restore failed while installing the database; the prior database was rolled back."
                : "Restore could not prepare the replacement database; the current database was preserved.", exception);
        }
        var cleanupTimer = Stopwatch.StartNew();
        foreach (var (_, aside) in movedAside) File.Delete(aside);
        logger.LogInformation("Restore rollback files removed stage_id={StageId} file_count={FileCount} elapsed_ms={ElapsedMs}",
            stageId, movedAside.Count, cleanupTimer.ElapsedMilliseconds);

        var stagedFileBytes = new FileInfo(stagedPath).Length;
        var preparedFileBytes = new FileInfo(livePath).Length;
        File.Delete(stagedPath);
        DeletePrepared(stagedPath);
        const int stagedCleared = 1;
        logger.LogInformation(
            "Restore completed stage_id={StageId} package_bytes={PackageBytes} installed_database_bytes={DatabaseBytes} table_count={TableCount} restored_stage_cleared={StagedPackagesCleared} total_elapsed_ms={ElapsedMs}",
            stageId, stagedFileBytes, preparedFileBytes, prepared.TableCount, stagedCleared, totalTimer.ElapsedMilliseconds);
        return new BackupRestoreResult(
            "restored", prepared.CreatedAt, prepared.TableCount.Value, false, prepared.CredentialsInvalidated,
            safety?.Filename, stagedCleared);
    }

    // Validates a package once and keeps its migrated database beside the staged package, so restore
    // installs it directly instead of decrypting, extracting, and integrity-checking it again.
    private PreparedStage PrepareStagedDatabase(
        string packagePath,
        string stagedPath,
        long maxBytes,
        string operationId)
    {
        var stageId = Path.GetFileName(stagedPath);
        var timer = Stopwatch.StartNew();
        var stageCreatedAt = ReadPreparedInfo(stagedPath)?.CreatedAt
            ?? DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        logger.LogInformation(
            "Prepared restore database creation started operation_id={OperationId} stage_id={StageId} package_bytes={PackageBytes} workspace_parent={WorkspaceParent}",
            operationId, stageId, new FileInfo(packagePath).Length, Path.GetDirectoryName(stagedPath));
        var validationTimer = Stopwatch.StartNew();
        UpdatePreparationStatus(stagedPath, stageCreatedAt, "preparing", "Authenticating and decrypting the backup.", 5);
        using var package = ValidatePackage(
            packagePath,
            maxBytes,
            Path.GetDirectoryName(stagedPath),
            operationId,
            (message, percent) => UpdatePreparationStatus(stagedPath, stageCreatedAt, "preparing", message, percent));
        logger.LogInformation(
            "Prepared restore package validation completed operation_id={OperationId} stage_id={StageId} database_bytes={DatabaseBytes} table_count={TableCount} elapsed_ms={ElapsedMs}",
            operationId, stageId, package.Summary.DatabaseSizeBytes, package.Summary.TableCount,
            validationTimer.ElapsedMilliseconds);
        var schemaTimer = Stopwatch.StartNew();
        UpdatePreparationStatus(stagedPath, stageCreatedAt, "preparing", "Applying database migrations.", 75);
        EnsureCurrentSchema(package.DatabasePath, operationId);
        logger.LogInformation("Prepared restore schema migration completed operation_id={OperationId} stage_id={StageId} elapsed_ms={ElapsedMs}",
            operationId, stageId, schemaTimer.ElapsedMilliseconds);
        UpdatePreparationStatus(stagedPath, stageCreatedAt, "preparing", "Invalidating restored sessions and outstanding account links.", 88);
        var invalidateTimer = Stopwatch.StartNew();
        var invalidated = InvalidateRestoredCredentials(package.DatabasePath);
        logger.LogInformation(
            "Prepared restore credentials invalidated operation_id={OperationId} stage_id={StageId} elapsed_ms={ElapsedMs} legacy_sessions={LegacySessions} sessions={Sessions} registration_invites={RegistrationInvites} password_reset_tokens={PasswordResetTokens} recovery_email_tokens={RecoveryEmailTokens} microsoft_sso_flows={MicrosoftSsoFlows}",
            operationId, stageId, invalidateTimer.ElapsedMilliseconds,
            invalidated.GetValueOrDefault("legacy_sessions"), invalidated.GetValueOrDefault("sessions"),
            invalidated.GetValueOrDefault("registration_invites"), invalidated.GetValueOrDefault("password_reset_tokens"),
            invalidated.GetValueOrDefault("recovery_email_tokens"), invalidated.GetValueOrDefault("microsoft_sso_flows"));
        UpdatePreparationStatus(stagedPath, stageCreatedAt, "preparing", "Finalizing the prepared database.", 95);
        File.Move(package.DatabasePath, PreparedDatabasePath(stagedPath), true);
        var prepared = new PreparedStage(
            package.Manifest.CreatedAt, package.Summary.TableCount, package.Summary.ModelIncluded,
            "ready", "Database prepared and ready to restore.", 100, null,
            DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture), invalidated);
        WritePreparedInfo(stagedPath, prepared);
        logger.LogInformation(
            "Prepared restore database persisted operation_id={OperationId} stage_id={StageId} prepared_database_bytes={PreparedDatabaseBytes} info_bytes={InfoBytes} elapsed_ms={ElapsedMs}",
            operationId, stageId, new FileInfo(PreparedDatabasePath(stagedPath)).Length,
            new FileInfo(PreparedInfoPath(stagedPath)).Length, timer.ElapsedMilliseconds);
        return prepared;
    }

    private static PreparedStage? ReadPreparedInfo(string stagedPath)
    {
        try
        {
            return JsonSerializer.Deserialize<PreparedStage>(File.ReadAllBytes(PreparedInfoPath(stagedPath)), JsonOptions);
        }
        catch (Exception exception) when (exception is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void UpdatePreparationStatus(
        string stagedPath,
        string fallbackCreatedAt,
        string state,
        string message,
        int percent,
        string? error = null)
    {
        var current = ReadPreparedInfo(stagedPath);
        WritePreparedInfo(stagedPath, new PreparedStage(
            current?.CreatedAt ?? fallbackCreatedAt,
            current?.TableCount,
            current?.ModelIncluded,
            state,
            message,
            Math.Clamp(percent, 0, 100),
            error,
            DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture)));
    }

    private void WritePreparationFailure(string stagedPath, Exception exception)
    {
        var current = ReadPreparedInfo(stagedPath);
        var message = exception.Message[..Math.Min(exception.Message.Length, 500)];
        WritePreparedInfo(stagedPath, new PreparedStage(
            current?.CreatedAt ?? DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            current?.TableCount,
            current?.ModelIncluded,
            "error",
            "Backup preparation failed.",
            current?.Percent ?? 0,
            message,
            DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture)));
    }

    private void WritePreparedInfo(string stagedPath, PreparedStage prepared)
    {
        var infoPath = PreparedInfoPath(stagedPath);
        var temporary = Path.Combine(Path.GetDirectoryName(infoPath)!, $".{Path.GetFileName(infoPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                SetPrivateFile(temporary);
                JsonSerializer.Serialize(stream, prepared, JsonOptions);
                stream.Flush(true);
            }
            File.Move(temporary, infoPath, true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private static string PreparedDatabasePath(string stagedPath) => Path.ChangeExtension(stagedPath, ".prepared.sqlite");

    private static string PreparedInfoPath(string stagedPath) => Path.ChangeExtension(stagedPath, ".prepared.json");

    private static void DeletePrepared(string stagedPath)
    {
        File.Delete(PreparedDatabasePath(stagedPath));
        File.Delete(PreparedInfoPath(stagedPath));
    }

    private long EncryptFile(
        string sourcePath,
        string destinationPath,
        long maxBytes,
        EncryptionKeySet keySet,
        string operationId,
        Action<long, long>? reportProgress = null)
    {
        var timer = Stopwatch.StartNew();
        var sourceBytes = new FileInfo(sourcePath).Length;
        logger.LogInformation(
            "Backup encryption started operation_id={OperationId} plaintext_bytes={PlaintextBytes} max_bytes={MaxBytes}",
            operationId, sourceBytes, maxBytes);
        var prefix = RandomNumberGenerator.GetBytes(8);
        var header = new BackupHeader(FormatVersion, "AES-256-GCM", keySet.ActiveKeyId, Convert.ToHexString(prefix).ToLowerInvariant(), ChunkSize);
        var headerBytes = JsonSerializer.SerializeToUtf8Bytes(header, JsonOptions);
        if (headerBytes.Length is < 1 or > MaxHeaderBytes) throw new BackupException("The encrypted backup header is invalid.");
        var lengthBytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(lengthBytes, (uint)headerBytes.Length);
        var frame = new byte[MagicBytes.Length + lengthBytes.Length + headerBytes.Length];
        MagicBytes.CopyTo(frame, 0);
        lengthBytes.CopyTo(frame, MagicBytes.Length);
        headerBytes.CopyTo(frame, MagicBytes.Length + lengthBytes.Length);
        var key = keySet.Keys[keySet.ActiveKeyId];
        using var aes = new AesGcm(key, TagSize);
        using var input = File.OpenRead(sourcePath);
        using var output = new FileStream(destinationPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, ChunkSize);
        SetPrivateFile(destinationPath);
        output.Write(frame);
        var buffer = new byte[ChunkSize];
        ulong index = 0;
        long plainSize = 0;
        var nextProgressLog = IoProgressLogInterval;
        while (true)
        {
            var read = input.Read(buffer, 0, buffer.Length);
            if (read == 0) break;
            plainSize += read;
            if (plainSize > maxBytes) throw new BackupException("The unencrypted backup archive exceeds BACKUP_MAX_BYTES.");
            var cipher = new byte[read];
            var tag = new byte[TagSize];
            aes.Encrypt(Nonce(prefix, index), buffer.AsSpan(0, read), cipher, tag, RecordAad(frame, 1, index));
            WriteRecord(output, 1, cipher, tag);
            index++;
            if (output.Position > maxBytes) throw new BackupException("The encrypted backup exceeds BACKUP_MAX_BYTES.");
            if (plainSize >= nextProgressLog)
            {
                LogIoProgress("encrypt", operationId, plainSize, sourceBytes, timer);
                reportProgress?.Invoke(plainSize, sourceBytes);
                nextProgressLog += IoProgressLogInterval;
            }
        }
        var finalTag = new byte[TagSize];
        aes.Encrypt(Nonce(prefix, index), ReadOnlySpan<byte>.Empty, Span<byte>.Empty, finalTag,
            RecordAad(frame, 2, index));
        WriteRecord(output, 2, [], finalTag);
        output.Flush(true);
        if (output.Length > maxBytes) throw new BackupException("The encrypted backup exceeds BACKUP_MAX_BYTES.");
        logger.LogInformation(
            "Backup encryption completed operation_id={OperationId} plaintext_bytes={PlaintextBytes} encrypted_bytes={EncryptedBytes} elapsed_ms={ElapsedMs} mib_per_second={MiBPerSecond}",
            operationId, plainSize, output.Length, timer.ElapsedMilliseconds, ThroughputMiBPerSecond(plainSize, timer));
        return output.Length;
    }

    private string DecryptFile(
        string sourcePath,
        string destinationPath,
        long maxBytes,
        string operationId,
        Action<long, long>? reportProgress = null)
    {
        var info = new FileInfo(sourcePath);
        if (info.Length <= 0 || info.Length > maxBytes) throw new BackupException("The encrypted backup is empty or exceeds BACKUP_MAX_BYTES.");
        var timer = Stopwatch.StartNew();
        logger.LogInformation(
            "Backup decryption started operation_id={OperationId} encrypted_bytes={EncryptedBytes} max_bytes={MaxBytes}",
            operationId, info.Length, maxBytes);
        var keySet = GetEncryptionKeys();
        Directory.CreateDirectory(Path.GetDirectoryName(destinationPath)!);
        try
        {
            using var input = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, ChunkSize, FileOptions.SequentialScan);
            if (!ReadExact(input, MagicBytes.Length).SequenceEqual(MagicBytes))
            {
                throw new BackupException("This is not a NOC Fusion encrypted backup.");
            }
            var lengthBytes = ReadExact(input, 4);
            var headerLength = BinaryPrimitives.ReadUInt32BigEndian(lengthBytes);
            if (headerLength is 0 or > MaxHeaderBytes) throw new BackupException("The encrypted backup header is invalid.");
            var headerBytes = ReadExact(input, (int)headerLength);
            var frame = new byte[MagicBytes.Length + lengthBytes.Length + headerBytes.Length];
            MagicBytes.CopyTo(frame, 0);
            lengthBytes.CopyTo(frame, MagicBytes.Length);
            headerBytes.CopyTo(frame, MagicBytes.Length + lengthBytes.Length);
            var header = JsonSerializer.Deserialize<BackupHeader>(headerBytes)
                ?? throw new BackupException("The encrypted backup header is invalid.");
            if (header.FormatVersion != FormatVersion) throw new BackupException("This encrypted backup format version is not supported.");
            if (header.Algorithm != "AES-256-GCM") throw new BackupException("The encrypted backup algorithm is not supported.");
            if (!keySet.Keys.TryGetValue(header.KeyId, out var key))
            {
                throw new BackupException("The encryption key required by this backup is not configured.");
            }
            byte[] prefix;
            try { prefix = Convert.FromHexString(header.NoncePrefix); }
            catch (FormatException exception) { throw new BackupException("The encrypted backup nonce is invalid.", exception); }
            if (prefix.Length != 8 || header.ChunkSize is < 64 * 1024 or > 8 * 1024 * 1024)
            {
                throw new BackupException("The encrypted backup header is invalid.");
            }

            using var aes = new AesGcm(key, TagSize);
            using var output = new FileStream(destinationPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, ChunkSize);
            SetPrivateFile(destinationPath);
            long plainSize = 0;
            ulong index = 0;
            var nextProgressLog = IoProgressLogInterval;
            while (true)
            {
                var recordType = input.ReadByte();
                if (recordType < 0) throw new BackupException("The encrypted backup is truncated.");
                var recordSize = BinaryPrimitives.ReadUInt32BigEndian(ReadExact(input, 4));
                if (recordType == 1)
                {
                    if (recordSize <= TagSize || recordSize > header.ChunkSize + TagSize)
                    {
                        throw new BackupException("The encrypted backup contains an invalid data chunk.");
                    }
                    var record = ReadExact(input, checked((int)recordSize));
                    var cipherLength = record.Length - TagSize;
                    var plaintext = new byte[cipherLength];
                    aes.Decrypt(Nonce(prefix, index), record.AsSpan(0, cipherLength), record.AsSpan(cipherLength),
                        plaintext, RecordAad(frame, 1, index));
                    plainSize += plaintext.Length;
                    if (plainSize > maxBytes) throw new BackupException("The decrypted backup exceeds BACKUP_MAX_BYTES.");
                    output.Write(plaintext);
                    index++;
                    if (plainSize >= nextProgressLog)
                    {
                        LogIoProgress("decrypt", operationId, plainSize, info.Length, timer);
                        reportProgress?.Invoke(plainSize, info.Length);
                        nextProgressLog += IoProgressLogInterval;
                    }
                    continue;
                }
                if (recordType != 2 || recordSize != TagSize)
                {
                    throw new BackupException("The encrypted backup contains an invalid final record.");
                }
                var finalTag = ReadExact(input, TagSize);
                aes.Decrypt(Nonce(prefix, index), ReadOnlySpan<byte>.Empty, finalTag, Span<byte>.Empty,
                    RecordAad(frame, 2, index));
                if (input.ReadByte() != -1) throw new BackupException("The encrypted backup has unexpected trailing data.");
                break;
            }
            logger.LogInformation(
                "Backup decryption completed operation_id={OperationId} encrypted_bytes={EncryptedBytes} plaintext_bytes={PlaintextBytes} elapsed_ms={ElapsedMs} mib_per_second={MiBPerSecond}",
                operationId, info.Length, plainSize, timer.ElapsedMilliseconds, ThroughputMiBPerSecond(plainSize, timer));
            return header.KeyId;
        }
        catch (CryptographicException exception)
        {
            logger.LogError(exception, "Backup decryption authentication failed operation_id={OperationId} elapsed_ms={ElapsedMs}",
                operationId, timer.ElapsedMilliseconds);
            File.Delete(destinationPath);
            throw new BackupException("Backup authentication failed; the file or encryption key is invalid.", exception);
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Backup decryption failed operation_id={OperationId} elapsed_ms={ElapsedMs}",
                operationId, timer.ElapsedMilliseconds);
            File.Delete(destinationPath);
            throw;
        }
    }

    private (long SizeBytes, string Sha256, int TableCount, string[] Tables) CreateSqliteSnapshot(
        string destinationPath,
        string operationId,
        Action<long, long>? onCopyProgress = null,
        Action? onCopyHeartbeat = null,
        Action? onIntegrityHeartbeat = null)
    {
        if (!File.Exists(connections.DatabasePath)) throw new BackupException("SQLite database file does not exist.");
        var timer = Stopwatch.StartNew();
        var sourceBytes = new FileInfo(connections.DatabasePath).Length;
        logger.LogInformation("SQLite online snapshot started operation_id={OperationId} source_bytes={SourceBytes}",
            operationId, sourceBytes);
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = destinationPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString();
        try
        {
            using var source = connections.Create();
            using var destination = new SqliteConnection(connectionString);
            source.Open();
            destination.Open();
            using (var timeout = source.CreateCommand())
            {
                timeout.CommandText = "PRAGMA busy_timeout=60000";
                timeout.ExecuteNonQuery();
            }
            using (StartHeartbeat("sqlite_online_snapshot", operationId, timer, onCopyHeartbeat))
            {
                if (onCopyProgress is null)
                {
                    source.BackupDatabase(destination);
                }
                else
                {
                    CopySqliteSnapshotWithProgress(source, destination, operationId, timer, onCopyProgress);
                }
            }
            destination.Close();
        }
        catch (SqliteException exception)
        {
            logger.LogError(exception, "SQLite online snapshot failed operation_id={OperationId} elapsed_ms={ElapsedMs}",
                operationId, timer.ElapsedMilliseconds);
            File.Delete(destinationPath);
            throw new BackupException("SQLite could not create a consistent online database snapshot.", exception);
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "SQLite online snapshot failed operation_id={OperationId} elapsed_ms={ElapsedMs}",
                operationId, timer.ElapsedMilliseconds);
            File.Delete(destinationPath);
            throw;
        }
        SetPrivateFile(destinationPath);
        logger.LogInformation("SQLite online snapshot copied operation_id={OperationId} snapshot_bytes={SnapshotBytes} elapsed_ms={ElapsedMs}",
            operationId, new FileInfo(destinationPath).Length, timer.ElapsedMilliseconds);
        return ReadDatabaseMetadata(destinationPath, hash: false, operationId: operationId,
            onHeartbeat: onIntegrityHeartbeat);
    }

    // Microsoft.Data.Sqlite.BackupDatabase performs one opaque full-copy step; restore needs page progress.
    private void CopySqliteSnapshotWithProgress(
        SqliteConnection source,
        SqliteConnection destination,
        string operationId,
        Stopwatch timer,
        Action<long, long> reportProgress)
    {
        var sourceHandle = source.Handle ?? throw new InvalidOperationException("The SQLite source connection is not open.");
        var destinationHandle = destination.Handle ?? throw new InvalidOperationException("The SQLite destination connection is not open.");
        using var backup = SQLitePCL.raw.sqlite3_backup_init(destinationHandle, "main", sourceHandle, "main");
        if (backup.IsInvalid)
        {
            SqliteException.ThrowExceptionForRC(SQLitePCL.raw.sqlite3_errcode(destinationHandle), destinationHandle);
            throw new BackupException("SQLite could not initialize the online snapshot.");
        }

        var lastReportedPercent = -1;
        var busyTimer = Stopwatch.StartNew();
        while (true)
        {
            var result = SQLitePCL.raw.sqlite3_backup_step(backup, SqliteBackupPageBatchSize);
            var totalPages = SQLitePCL.raw.sqlite3_backup_pagecount(backup);
            var remainingPages = SQLitePCL.raw.sqlite3_backup_remaining(backup);
            if (totalPages > 0)
            {
                var copiedPages = Math.Clamp(totalPages - remainingPages, 0, totalPages);
                var percent = (int)Math.Clamp(copiedPages * 100d / totalPages, 0, 100);
                if (percent > lastReportedPercent)
                {
                    lastReportedPercent = percent;
                    logger.LogInformation(
                        "SQLite online snapshot progress operation_id={OperationId} copied_pages={CopiedPages} total_pages={TotalPages} percent={Percent} elapsed_ms={ElapsedMs}",
                        operationId, copiedPages, totalPages, percent, timer.ElapsedMilliseconds);
                    reportProgress(copiedPages, totalPages);
                }
            }

            if (result == SQLitePCL.raw.SQLITE_DONE) return;
            if (result == SQLitePCL.raw.SQLITE_OK)
            {
                busyTimer.Restart();
                continue;
            }
            if (result is SQLitePCL.raw.SQLITE_BUSY or SQLitePCL.raw.SQLITE_LOCKED)
            {
                if (busyTimer.Elapsed > TimeSpan.FromSeconds(60))
                {
                    SqliteException.ThrowExceptionForRC(result, destinationHandle);
                }
                Thread.Sleep(TimeSpan.FromMilliseconds(50));
                continue;
            }
            SqliteException.ThrowExceptionForRC(result, destinationHandle);
            throw new BackupException("SQLite stopped the online snapshot before it completed.");
        }
    }

    private (long SizeBytes, string Sha256, int TableCount, string[] Tables) ReadDatabaseMetadata(
        string path,
        bool hash = true,
        string operationId = "unknown",
        Action? onHeartbeat = null)
    {
        var timer = Stopwatch.StartNew();
        var fileBytes = new FileInfo(path).Length;
        logger.LogInformation("SQLite verification started operation_id={OperationId} file={FileName} bytes={Bytes} compute_sha256={ComputeSha256}",
            operationId, Path.GetFileName(path), fileBytes, hash);
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        }.ToString();
        using var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();
            var integrityTimer = Stopwatch.StartNew();
            using var integrity = connection.CreateCommand();
            integrity.CommandText = "PRAGMA integrity_check";
            string? integrityResult;
            using (StartHeartbeat("sqlite_integrity_check", operationId, integrityTimer, onHeartbeat))
            {
                integrityResult = (string?)integrity.ExecuteScalar();
            }
            logger.LogInformation("SQLite integrity check completed operation_id={OperationId} file={FileName} result={IntegrityResult} elapsed_ms={ElapsedMs}",
                operationId, Path.GetFileName(path), integrityResult, integrityTimer.ElapsedMilliseconds);
            if (!string.Equals(integrityResult, "ok", StringComparison.Ordinal))
            {
                logger.LogError("SQLite integrity check returned errors operation_id={OperationId} file={FileName} result={IntegrityResult}",
                    operationId, Path.GetFileName(path), integrityResult);
                throw new BackupException("The SQLite database failed PRAGMA integrity_check.");
            }
            var inventoryTimer = Stopwatch.StartNew();
            using var tablesCommand = connection.CreateCommand();
            tablesCommand.CommandText = "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name";
            using var reader = tablesCommand.ExecuteReader();
            var tables = new List<string>();
            while (reader.Read()) tables.Add(reader.GetString(0));
            logger.LogInformation("SQLite table inventory read operation_id={OperationId} file={FileName} table_count={TableCount} elapsed_ms={ElapsedMs}",
                operationId, Path.GetFileName(path), tables.Count, inventoryTimer.ElapsedMilliseconds);
            var info = new FileInfo(path);
            var digest = "";
            if (hash)
            {
                digest = Sha256(path, operationId);
            }
            logger.LogInformation("SQLite verification completed operation_id={OperationId} file={FileName} bytes={Bytes} table_count={TableCount} elapsed_ms={ElapsedMs}",
                operationId, Path.GetFileName(path), info.Length, tables.Count, timer.ElapsedMilliseconds);
            return (info.Length, digest, tables.Count, tables.ToArray());
        }
        catch (SqliteException exception)
        {
            logger.LogError(exception, "SQLite verification failed operation_id={OperationId} file={FileName} elapsed_ms={ElapsedMs}",
                operationId, Path.GetFileName(path), timer.ElapsedMilliseconds);
            throw new BackupException("The SQLite database could not be read or verified.", exception);
        }
    }

    private ValidatedPackage ValidatePackage(
        string packagePath,
        long maxBytes,
        string? workspaceParent = null,
        string? operationId = null,
        Action<string, int>? reportPreparation = null)
    {
        var encrypted = new FileInfo(packagePath);
        if (!encrypted.Exists || encrypted.Length <= 0 || encrypted.Length > maxBytes)
        {
            throw new BackupException("The encrypted backup is empty or exceeds BACKUP_MAX_BYTES.");
        }
        operationId ??= Path.GetFileName(packagePath);
        var timer = Stopwatch.StartNew();
        logger.LogInformation("Backup package validation started operation_id={OperationId} encrypted_bytes={EncryptedBytes} max_bytes={MaxBytes} workspace_parent={WorkspaceParent}",
            operationId, encrypted.Length, maxBytes, workspaceParent);
        var workspace = TemporaryWorkspace.Create("noc-ifc-validate-", workspaceParent);
        try
        {
            var zipPath = Path.Combine(workspace.Path, "payload.zip");
            reportPreparation?.Invoke("Decrypting and authenticating the encrypted package.", 10);
            var keyId = DecryptFile(packagePath, zipPath, maxBytes, operationId, (completed, total) =>
            {
                var percent = total <= 0 ? 10 : 10 + (int)Math.Clamp(completed * 20d / total, 0, 20);
                reportPreparation?.Invoke("Decrypting and authenticating the encrypted package.", percent);
            });
            var databasePath = Path.Combine(workspace.Path, "database.sqlite");
            BackupManifest manifest;
            var extractionTimer = Stopwatch.StartNew();
            reportPreparation?.Invoke("Extracting the database and checking package contents.", 32);
            using (var archiveStream = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read, ChunkSize, FileOptions.SequentialScan))
            using (var archive = new ZipArchive(archiveStream, ZipArchiveMode.Read))
            {
                var entries = archive.Entries;
                var names = entries.Select(entry => entry.FullName).ToArray();
                if (names.Length != names.Distinct(StringComparer.Ordinal).Count()
                    || !names.Contains("manifest.json", StringComparer.Ordinal))
                {
                    throw new BackupException("The backup archive has duplicate entries or no manifest.");
                }
                if (entries.Any(entry => entry.FullName.EndsWith('/') || entry.FullName.StartsWith('/')
                        || entry.FullName.StartsWith('\\') || entry.FullName.Contains('\\')
                        || entry.FullName.Split('/').Contains("..", StringComparer.Ordinal)
                        || entry.Length > maxBytes || entry.CompressedLength > maxBytes))
                {
                    throw new BackupException("The backup archive contains an unsafe or unsupported entry.");
                }
                var manifestEntry = archive.GetEntry("manifest.json")!;
                if (manifestEntry.Length > MaxManifestBytes) throw new BackupException("The backup manifest is too large.");
                manifest = ParseManifest(ReadEntryBounded(manifestEntry, MaxManifestBytes), names, maxBytes);
                if (manifest.FormatVersion == 1 && entries.Any(entry => entry.Length != entry.CompressedLength))
                {
                    throw new BackupException("The backup archive uses compression not supported by its manifest version.");
                }
                CopyEntryVerified(archive.GetEntry("database.sqlite")!, databasePath,
                    manifest.Database!.SizeBytes, manifest.Database.Sha256!, maxBytes, operationId,
                    (completed, total) =>
                    {
                        var percent = total <= 0 ? 32 : 32 + (int)Math.Clamp(completed * 24d / total, 0, 24);
                        reportPreparation?.Invoke("Extracting and checksum-verifying the database.", percent);
                    });
                if (manifest.Model is not null)
                {
                    var modelPath = Path.Combine(workspace.Path, "legacy-model.bin");
                    CopyEntryVerified(archive.GetEntry("model/ml_model.pkl")!, modelPath,
                        manifest.Model.SizeBytes, manifest.Model.Sha256!, maxBytes, operationId);
                    File.Delete(modelPath);
                }
            }
            logger.LogInformation("Backup archive extraction completed operation_id={OperationId} archive_bytes={ArchiveBytes} database_bytes={DatabaseBytes} model_included={ModelIncluded} elapsed_ms={ElapsedMs}",
                operationId, new FileInfo(zipPath).Length, manifest.Database!.SizeBytes, manifest.Model is not null,
                extractionTimer.ElapsedMilliseconds);
            File.Delete(zipPath);
            // The extraction already verified the manifest SHA-256; only integrity and tables remain.
            reportPreparation?.Invoke("Checking SQLite integrity and table inventory.", 60);
            var dbMetadata = ReadDatabaseMetadata(databasePath, hash: false, operationId: operationId);
            if (!dbMetadata.Tables.SequenceEqual(manifest.Database!.Tables!, StringComparer.Ordinal))
            {
                throw new BackupException("The SQLite table inventory does not match the backup manifest.");
            }
            reportPreparation?.Invoke("Package validated; database is ready for migration.", 70);
            logger.LogInformation("Backup package validation completed operation_id={OperationId} encrypted_bytes={EncryptedBytes} database_bytes={DatabaseBytes} table_count={TableCount} elapsed_ms={ElapsedMs}",
                operationId, encrypted.Length, dbMetadata.SizeBytes, dbMetadata.TableCount, timer.ElapsedMilliseconds);
            return new ValidatedPackage(workspace, databasePath, manifest,
                new BackupValidationResult(keyId, manifest.Database.TableCount, manifest.Database.SizeBytes,
                    manifest.Model is not null, manifest.Reason, encrypted.Length));
        }
        catch (InvalidDataException exception)
        {
            logger.LogError(exception, "Backup package validation rejected invalid archive operation_id={OperationId} encrypted_bytes={EncryptedBytes} elapsed_ms={ElapsedMs}",
                operationId, encrypted.Length, timer.ElapsedMilliseconds);
            workspace.Dispose();
            throw new BackupException("The encrypted backup archive is corrupt or unsupported.", exception);
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Backup package validation failed operation_id={OperationId} encrypted_bytes={EncryptedBytes} elapsed_ms={ElapsedMs}",
                operationId, encrypted.Length, timer.ElapsedMilliseconds);
            workspace.Dispose();
            throw;
        }
    }

    private static BackupManifest ParseManifest(byte[] bytes, string[] names, long maxBytes)
    {
        BackupManifest manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<BackupManifest>(bytes)
                ?? throw new BackupException("The backup manifest is corrupt.");
        }
        catch (JsonException exception)
        {
            throw new BackupException("The backup manifest is corrupt.", exception);
        }
        if (manifest.FormatVersion is not (1 or ManifestFormatVersion))
        {
            throw new BackupException("This backup manifest version is not supported.");
        }
        if (manifest.BackupKind is not ("manual" or "scheduled")) throw new BackupException("The backup kind is invalid.");
        if (!DateTimeOffset.TryParse(manifest.CreatedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out _))
        {
            throw new BackupException("The backup manifest creation timestamp is invalid.");
        }
        var database = manifest.Database;
        if (database is null || database.File != "database.sqlite" || database.Integrity != "ok"
            || !ValidFileMetadata(database.SizeBytes, database.Sha256, maxBytes)
            || database.Tables is null || database.TableCount != database.Tables.Length)
        {
            throw new BackupException("The backup manifest database metadata is invalid.");
        }
        var category = manifest.BackupCategory ?? manifest.BackupKind;
        if (category is not ("manual" or "pre-restore" or "scheduled"))
        {
            throw new BackupException("The backup manifest category is invalid.");
        }
        if (category == "pre-restore" && manifest.BackupKind != "manual")
        {
            throw new BackupException("A pre-restore safety package must have manual retention.");
        }
        var expectedNames = new HashSet<string>(["manifest.json", "database.sqlite"], StringComparer.Ordinal);
        if (manifest.Model is { } model)
        {
            if (model.File != "model/ml_model.pkl" || !ValidFileMetadata(model.SizeBytes, model.Sha256, maxBytes))
            {
                throw new BackupException("The backup manifest model payload is invalid.");
            }
            expectedNames.Add(model.File);
        }
        if (!expectedNames.SetEquals(names)) throw new BackupException("The backup archive contains missing or unexpected files.");
        var payload = database.SizeBytes + (manifest.Model?.SizeBytes ?? 0);
        if (payload > maxBytes) throw new BackupException("The backup payload exceeds BACKUP_MAX_BYTES.");
        return manifest with { BackupCategory = category };
    }

    private static bool ValidFileMetadata(long size, string? digest, long maxBytes) =>
        size > 0 && size <= maxBytes && digest is not null && Sha256Pattern.IsMatch(digest);

    private static byte[] ReadEntryBounded(ZipArchiveEntry entry, int maximum)
    {
        if (entry.Length > maximum) throw new BackupException("The backup manifest is too large.");
        using var source = entry.Open();
        using var buffer = new MemoryStream();
        var bytes = new byte[64 * 1024];
        while (true)
        {
            var read = source.Read(bytes, 0, bytes.Length);
            if (read == 0) break;
            if (buffer.Length + read > maximum) throw new BackupException("The backup manifest is too large.");
            buffer.Write(bytes, 0, read);
        }
        return buffer.ToArray();
    }

    private void CopyEntryVerified(
        ZipArchiveEntry entry,
        string destinationPath,
        long expectedSize,
        string expectedDigest,
        long maxBytes,
        string operationId,
        Action<long, long>? reportProgress = null)
    {
        if (entry.Length != expectedSize || expectedSize > maxBytes)
        {
            throw new BackupException($"The backup payload size is invalid for {entry.FullName}.");
        }
        using var source = entry.Open();
        using var output = new FileStream(destinationPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024);
        SetPrivateFile(destinationPath);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[1024 * 1024];
        long size = 0;
        var timer = Stopwatch.StartNew();
        var nextProgressLog = IoProgressLogInterval;
        logger.LogInformation("Backup entry extraction started operation_id={OperationId} entry={Entry} expected_bytes={ExpectedBytes}",
            operationId, entry.FullName, expectedSize);
        while (true)
        {
            var read = source.Read(buffer, 0, buffer.Length);
            if (read == 0) break;
            size += read;
            if (size > expectedSize || size > maxBytes)
            {
                throw new BackupException($"The backup payload size is invalid for {entry.FullName}.");
            }
            hash.AppendData(buffer, 0, read);
            output.Write(buffer, 0, read);
            if (size >= nextProgressLog)
            {
                LogIoProgress($"extract_{entry.FullName}", operationId, size, expectedSize, timer);
                reportProgress?.Invoke(size, expectedSize);
                nextProgressLog += IoProgressLogInterval;
            }
        }
        output.Flush(true);
        var digest = Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        if (size != expectedSize || digest != expectedDigest)
        {
            logger.LogError("Backup entry checksum mismatch operation_id={OperationId} entry={Entry} expected_bytes={ExpectedBytes} actual_bytes={ActualBytes} sha256_match={HashMatches} elapsed_ms={ElapsedMs}",
                operationId, entry.FullName, expectedSize, size, digest == expectedDigest, timer.ElapsedMilliseconds);
            File.Delete(destinationPath);
            throw new BackupException($"The backup checksum does not match for {entry.FullName}.");
        }
        logger.LogInformation("Backup entry extraction completed operation_id={OperationId} entry={Entry} bytes={Bytes} elapsed_ms={ElapsedMs} mib_per_second={MiBPerSecond}",
            operationId, entry.FullName, size, timer.ElapsedMilliseconds, ThroughputMiBPerSecond(size, timer));
    }

    private BackupManifest CreateArchive(
        string databasePath,
        string archivePath,
        BackupManifest manifest,
        string operationId,
        Action<long, long>? reportProgress = null)
    {
        var databaseBytes = new FileInfo(databasePath).Length;
        var timer = Stopwatch.StartNew();
        logger.LogInformation("Backup archive creation started backup_id={BackupId} database_bytes={DatabaseBytes}",
            operationId, databaseBytes);
        using var output = new FileStream(archivePath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        using (var archive = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
        {
            var databaseEntry = archive.CreateEntry("database.sqlite", CompressionLevel.Fastest);
            databaseEntry.ExternalAttributes = 0x180 << 16;
            using (var target = databaseEntry.Open())
            using (var source = new FileStream(databasePath, FileMode.Open, FileAccess.Read, FileShare.Read,
                       ChunkSize, FileOptions.SequentialScan))
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                var buffer = new byte[ChunkSize];
                long copied = 0;
                var nextProgressLog = IoProgressLogInterval;
                while (true)
                {
                    var read = source.Read(buffer, 0, buffer.Length);
                    if (read == 0) break;
                    target.Write(buffer, 0, read);
                    hash.AppendData(buffer, 0, read);
                    copied += read;
                    if (copied >= nextProgressLog)
                    {
                        LogIoProgress("archive_database", operationId, copied, databaseBytes, timer);
                        reportProgress?.Invoke(copied, databaseBytes);
                        nextProgressLog += IoProgressLogInterval;
                    }
                }
                manifest = manifest with
                {
                    FormatVersion = ManifestFormatVersion,
                    Database = manifest.Database! with
                    {
                        Sha256 = Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant(),
                    },
                };
            }
            var manifestEntry = archive.CreateEntry("manifest.json", CompressionLevel.NoCompression);
            manifestEntry.ExternalAttributes = 0x180 << 16;
            using var manifestStream = manifestEntry.Open();
            JsonSerializer.Serialize(manifestStream, manifest, JsonOptions);
        }
        output.Flush(true);
        logger.LogInformation("Backup archive creation completed backup_id={BackupId} database_bytes={DatabaseBytes} archive_bytes={ArchiveBytes} elapsed_ms={ElapsedMs} mib_per_second={MiBPerSecond}",
            operationId, databaseBytes, output.Length, timer.ElapsedMilliseconds,
            ThroughputMiBPerSecond(databaseBytes, timer));
        return manifest;
    }

    private static IReadOnlyDictionary<string, int> InvalidateRestoredCredentials(string databasePath)
    {
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWrite,
            Pooling = false,
        }.ToString();
        using var connection = new SqliteConnection(connectionString);
        connection.Open();
        using var transaction = connection.BeginTransaction();
        var now = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        counts["legacy_sessions"] = ExecuteCount(connection, transaction,
            "UPDATE users SET session_token = NULL WHERE session_token IS NOT NULL");
        counts["sessions"] = ExecuteCount(connection, transaction, "DELETE FROM user_sessions");
        counts["registration_invites"] = ExecuteCount(connection, transaction,
            "UPDATE registration_invites SET revoked_at = $now WHERE revoked_at IS NULL AND used_at IS NULL", ("$now", now));
        counts["password_reset_tokens"] = ExecuteCount(connection, transaction,
            "UPDATE password_reset_tokens SET used_at = $now WHERE used_at IS NULL", ("$now", now));
        counts["recovery_email_tokens"] = ExecuteCount(connection, transaction,
            "UPDATE email_change_requests SET status = 'invalidated', verification_token_hash = NULL, verification_expires_at = NULL WHERE status = 'pending_verification' AND verification_token_hash IS NOT NULL");
        counts["microsoft_sso_flows"] = ExecuteCount(connection, transaction,
            "UPDATE microsoft_sso_flows SET consumed_at = $now WHERE consumed_at IS NULL", ("$now", now));
        transaction.Commit();
        return counts;
    }

    private static int ExecuteCount(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        params (string Name, object Value)[] parameters)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        return command.ExecuteNonQuery();
    }

    // Brings an extracted (temporary) backup database to the current EF migration: Python-era
    // packages at Alembic 20261125_0025 are adopted, older EF packages get pending migrations.
    private void EnsureCurrentSchema(string databasePath, string operationId)
    {
        var timer = Stopwatch.StartNew();
        logger.LogInformation("Backup database migration started operation_id={OperationId} file={FileName} bytes={Bytes}",
            operationId, Path.GetFileName(databasePath), new FileInfo(databasePath).Length);
        try
        {
            var pending = DatabaseMigrator.Migrate(databasePath);
            logger.LogInformation(
                "Backup database migration completed operation_id={OperationId} file={FileName} applied_migrations={MigrationCount} migrations={Migrations} elapsed_ms={ElapsedMs}",
                operationId, Path.GetFileName(databasePath), pending.Count,
                string.Join(",", pending), timer.ElapsedMilliseconds);
        }
        catch (InvalidOperationException exception)
        {
            logger.LogWarning(exception, "Backup database migration rejected operation_id={OperationId} elapsed_ms={ElapsedMs}",
                operationId, timer.ElapsedMilliseconds);
            throw new BackupException($"This backup cannot be migrated to the current schema: {exception.Message}");
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Backup database migration failed operation_id={OperationId} elapsed_ms={ElapsedMs}",
                operationId, timer.ElapsedMilliseconds);
            throw;
        }
    }

    private static void RemoveSidecars(string databasePath)
    {
        foreach (var suffix in new[] { "-wal", "-shm", "-journal" }) File.Delete(databasePath + suffix);
    }

    private static string? Truncate(string? value, int maximum) =>
        string.IsNullOrWhiteSpace(value) ? null : value[..Math.Min(value.Length, maximum)];

    private void LogIoProgress(string phase, string operationId, long completedBytes, long? totalBytes, Stopwatch timer)
    {
        double? percent = totalBytes is > 0 ? Math.Round(completedBytes * 100d / totalBytes.Value, 1) : null;
        logger.LogInformation(
            "Backup I/O progress phase={Phase} operation_id={OperationId} completed_bytes={CompletedBytes} total_bytes={TotalBytes} percent={Percent} elapsed_ms={ElapsedMs} mib_per_second={MiBPerSecond}",
            phase, operationId, completedBytes, totalBytes, percent, timer.ElapsedMilliseconds,
            ThroughputMiBPerSecond(completedBytes, timer));
    }

    private IDisposable StartHeartbeat(string phase, string operationId, Stopwatch timer, Action? onHeartbeat = null) =>
        new Timer(_ =>
        {
            logger.LogInformation("Backup operation still running phase={Phase} operation_id={OperationId} elapsed_ms={ElapsedMs}",
                phase, operationId, timer.ElapsedMilliseconds);
            try
            {
                onHeartbeat?.Invoke();
            }
            catch (Exception exception)
            {
                logger.LogWarning(exception, "Backup progress heartbeat failed phase={Phase} operation_id={OperationId}",
                    phase, operationId);
            }
        },
            null, TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(15));

    private static double ThroughputMiBPerSecond(long bytes, Stopwatch timer) =>
        Math.Round(bytes / 1048576d / Math.Max(timer.Elapsed.TotalSeconds, 0.001), 1);

    private static string BackupFilename(string category, string createdAt, string id)
    {
        var timestamp = DateTimeOffset.Parse(createdAt, CultureInfo.InvariantCulture).UtcDateTime
            .ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        return $"noc-ifc-{category}-{timestamp}-{id}.nocbackup";
    }

    private static void WriteRecord(Stream output, byte recordType, byte[] ciphertext, byte[] tag)
    {
        output.WriteByte(recordType);
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)(ciphertext.Length + tag.Length)));
        output.Write(length);
        output.Write(ciphertext);
        output.Write(tag);
    }

    private static byte[] Nonce(byte[] prefix, ulong index)
    {
        if (index >= 1UL << 32) throw new BackupException("The backup exceeds the supported encrypted chunk count.");
        var nonce = new byte[12];
        prefix.CopyTo(nonce, 0);
        BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(8), (uint)index);
        return nonce;
    }

    private static byte[] RecordAad(byte[] headerFrame, byte recordType, ulong index)
    {
        var aad = new byte[headerFrame.Length + 9];
        headerFrame.CopyTo(aad, 0);
        aad[headerFrame.Length] = recordType;
        BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(headerFrame.Length + 1), index);
        return aad;
    }

    private static byte[] ReadExact(Stream source, int count)
    {
        var result = new byte[count];
        var readTotal = 0;
        while (readTotal < count)
        {
            var read = source.Read(result, readTotal, count - readTotal);
            if (read == 0) throw new BackupException("The encrypted backup is truncated.");
            readTotal += read;
        }
        return result;
    }

    private long GetMaxBytes()
    {
        var raw = configuration.MaxBytes;
        if (string.IsNullOrWhiteSpace(raw)) return DefaultMaxBytes;
        if (!long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var bytes)
            || bytes <= 0 || bytes > HardMaxBytes)
        {
            throw new BackupException("BACKUP_MAX_BYTES must be a positive integer no larger than 107374182400.");
        }
        return bytes;
    }

    private EncryptionKeySet GetEncryptionKeys()
    {
        var raw = configuration.KeysJson;
        var activeId = string.IsNullOrWhiteSpace(configuration.ActiveKeyId) ? "primary" : configuration.ActiveKeyId;
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new BackupException("Backups are unavailable: the server has no backup encryption key (BACKUP_ENCRYPTION_KEYS).");
        }
        if (!KeyIdPattern.IsMatch(activeId))
        {
            throw new BackupException("BACKUP_ENCRYPTION_ACTIVE_KEY_ID must be a valid backup key ID.");
        }
        Dictionary<string, string> parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<Dictionary<string, string>>(raw)
                ?? throw new BackupException("BACKUP_ENCRYPTION_KEYS must be a JSON object.");
        }
        catch (JsonException exception)
        {
            throw new BackupException("BACKUP_ENCRYPTION_KEYS must be a JSON object of key IDs and hex keys.", exception);
        }
        if (parsed.Count == 0) throw new BackupException("BACKUP_ENCRYPTION_KEYS must be a non-empty JSON object.");
        var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var (keyId, hex) in parsed)
        {
            if (!KeyIdPattern.IsMatch(keyId) || hex is null || !Regex.IsMatch(hex, "^[0-9a-fA-F]{64}$", RegexOptions.CultureInvariant))
            {
                throw new BackupException("Backup encryption key IDs and values must use valid IDs and 64-character hex keys.");
            }
            keys[keyId] = Convert.FromHexString(hex);
        }
        if (!keys.ContainsKey(activeId))
        {
            throw new BackupException("The active backup encryption key ID is not present in BACKUP_ENCRYPTION_KEYS.");
        }
        return new EncryptionKeySet(keys, activeId);
    }

    private bool TryGetEncryptionKeys(out EncryptionKeySet? keySet)
    {
        try
        {
            keySet = GetEncryptionKeys();
            return true;
        }
        catch (BackupException)
        {
            keySet = null;
            return false;
        }
    }

    private string BackupDirectory() =>
        Path.Combine(Path.GetDirectoryName(connections.DatabasePath)!, "backups");

    private string EnsureDirectory(string path)
    {
        Directory.CreateDirectory(path);
        SetPrivateDirectory(path);
        return Path.GetFullPath(path);
    }

    private string GetBackupPath(string backupId)
    {
        if (!BackupNamePattern.IsMatch(backupId)) throw new BackupException("Backup not found.");
        var path = Path.Combine(EnsureDirectory(BackupDirectory()), backupId);
        if (!IsRegularFile(path)) throw new BackupException("Backup not found.");
        return path;
    }

    private string GetStagedBackupPath(string stageId)
    {
        if (!StagedNamePattern.IsMatch(stageId)) throw new BackupException("Staged backup not found.");
        var path = Path.Combine(EnsureDirectory(Path.Combine(BackupDirectory(), "staged")), stageId);
        if (!IsRegularFile(path)) throw new BackupException("Staged backup not found.");
        return path;
    }

    private static FileStream AcquireLock(string root)
    {
        var path = Path.Combine(root, ".backup.lock");
        try
        {
            var stream = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            SetPrivateFile(path);
            return stream;
        }
        catch (IOException exception)
        {
            throw new BackupException("Another backup operation is in progress.", exception);
        }
    }

    private FileStream? TryAcquireBackupLock(string root)
    {
        var path = Path.Combine(root, ".backup.lock");
        try
        {
            var stream = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            SetPrivateFile(path);
            return stream;
        }
        catch (IOException exception)
        {
            logger.LogDebug(exception, "Restore preparer waiting for backup lock");
            return null;
        }
    }

    private static BackupEntry? TryBackupRecord(string path)
    {
        var filename = Path.GetFileName(path);
        var match = BackupNamePattern.Match(filename);
        if (!match.Success || !IsRegularFile(path)) return null;
        var createdAt = DateTime.ParseExact(match.Groups[2].Value, "yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal)
            .ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        return new BackupEntry(filename, filename, match.Groups[1].Value, createdAt, new FileInfo(path).Length);
    }

    private static bool IsRegularFile(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            return (attributes & FileAttributes.Directory) == 0 && (attributes & FileAttributes.ReparsePoint) == 0;
        }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static void PruneScheduled(string root, int keep)
    {
        var scheduled = Directory.EnumerateFiles(root, "noc-ifc-scheduled-*.nocbackup", SearchOption.TopDirectoryOnly)
            .Where(path => BackupNamePattern.IsMatch(Path.GetFileName(path)) && IsRegularFile(path))
            .OrderByDescending(path => File.GetLastWriteTimeUtc(path)).ToArray();
        foreach (var path in scheduled.Skip(keep)) File.Delete(path);
    }

    private static void SetPrivateDirectory(string path)
    {
        if (OperatingSystem.IsWindows()) return;
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    private static void SetPrivateFile(string path)
    {
        if (OperatingSystem.IsWindows()) return;
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private string Sha256(string path, string operationId)
    {
        var timer = Stopwatch.StartNew();
        var totalBytes = new FileInfo(path).Length;
        logger.LogInformation("SQLite SHA-256 started operation_id={OperationId} file={FileName} bytes={Bytes}",
            operationId, Path.GetFileName(path), totalBytes);
        using var stream = File.OpenRead(path);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[8 * 1024 * 1024];
        long hashedBytes = 0;
        var nextProgressLog = IoProgressLogInterval;
        while (true)
        {
            var read = stream.Read(buffer, 0, buffer.Length);
            if (read == 0) break;
            hash.AppendData(buffer, 0, read);
            hashedBytes += read;
            if (hashedBytes >= nextProgressLog)
            {
                LogIoProgress("sha256", operationId, hashedBytes, totalBytes, timer);
                nextProgressLog += IoProgressLogInterval;
            }
        }
        logger.LogInformation("SQLite SHA-256 completed operation_id={OperationId} file={FileName} bytes={Bytes} elapsed_ms={ElapsedMs} mib_per_second={MiBPerSecond}",
            operationId, Path.GetFileName(path), hashedBytes, timer.ElapsedMilliseconds,
            ThroughputMiBPerSecond(hashedBytes, timer));
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    private sealed record PreparedStage(
        [property: JsonPropertyName("created_at")] string CreatedAt,
        [property: JsonPropertyName("table_count")] int? TableCount,
        [property: JsonPropertyName("model_included")] bool? ModelIncluded,
        [property: JsonPropertyName("state")] string State = "ready",
        [property: JsonPropertyName("message")] string? Message = null,
        [property: JsonPropertyName("progress")] int? Percent = 100,
        [property: JsonPropertyName("error")] string? Error = null,
        [property: JsonPropertyName("updated_at")] string? UpdatedAt = null,
        [property: JsonPropertyName("credentials_invalidated")] IReadOnlyDictionary<string, int>? CredentialsInvalidated = null);
    private sealed record EncryptionKeySet(IReadOnlyDictionary<string, byte[]> Keys, string ActiveKeyId);
    private sealed record BackupHeader(
        [property: JsonPropertyName("format_version")] int FormatVersion,
        [property: JsonPropertyName("algorithm")] string Algorithm,
        [property: JsonPropertyName("key_id")] string KeyId,
        [property: JsonPropertyName("nonce_prefix")] string NoncePrefix,
        [property: JsonPropertyName("chunk_size")] int ChunkSize);
    private sealed record BackupFileManifest(
        [property: JsonPropertyName("integrity")] string Integrity,
        [property: JsonPropertyName("tables")] string[]? Tables,
        [property: JsonPropertyName("table_count")] int TableCount,
        [property: JsonPropertyName("size_bytes")] long SizeBytes,
        [property: JsonPropertyName("sha256")] string? Sha256,
        [property: JsonPropertyName("file")] string File);
    private sealed record BackupManifest(
        [property: JsonPropertyName("format_version")] int FormatVersion,
        [property: JsonPropertyName("created_at")] string CreatedAt,
        [property: JsonPropertyName("backup_kind")] string BackupKind,
        [property: JsonPropertyName("backup_category")] string? BackupCategory,
        [property: JsonPropertyName("reason")] string? Reason,
        [property: JsonPropertyName("created_by")] string? CreatedBy,
        [property: JsonPropertyName("database")] BackupFileManifest? Database,
        [property: JsonPropertyName("model")] BackupFileManifest? Model);

    private sealed class TemporaryWorkspace(string path) : IDisposable
    {
        public string Path { get; } = path;
        public static TemporaryWorkspace Create(string prefix, string? parent = null)
        {
            if (parent is null) return new(Directory.CreateTempSubdirectory(prefix).FullName);
            var path = System.IO.Path.Combine(parent, $".{prefix}{Guid.NewGuid():N}");
            Directory.CreateDirectory(path);
            SetPrivateDirectory(path);
            return new(path);
        }
        public void Dispose()
        {
            try { Directory.Delete(Path, true); }
            catch (DirectoryNotFoundException) { }
        }
    }

    private sealed class ValidatedPackage(
        TemporaryWorkspace workspace,
        string databasePath,
        BackupManifest manifest,
        BackupValidationResult summary) : IDisposable
    {
        public TemporaryWorkspace Workspace { get; } = workspace;
        public string DatabasePath { get; } = databasePath;
        public BackupManifest Manifest { get; } = manifest;
        public BackupValidationResult Summary { get; } = summary;
        public void Dispose() => Workspace.Dispose();
    }
}
