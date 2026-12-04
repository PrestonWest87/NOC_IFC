using NocIfc.Domain.BackupRestore;

namespace NocIfc.Application.Abstractions.BackupRestore;

public interface IBackupManager
{
    BackupStatus GetStatus();
    /// <summary>The backup currently being created by any process sharing the backup directory, or null.</summary>
    ActiveBackup? GetActiveBackup();
    BackupEntry CreateBackup(string kind, string? reason = null, string? createdBy = null);
    IReadOnlyList<BackupEntry> ListBackups();
    FileStream OpenBackupRead(string backupId);
    void DeleteBackup(string backupId);
    StagedBackupEntry StageUpload(Stream source, string? operationId = null);
    Task WaitForBackupOperationsIdleAsync(string operationId, CancellationToken cancellationToken);
    IReadOnlyList<StagedBackupEntry> ListStagedBackups();
    void DeleteStagedBackup(string stageId);
    BackupValidationResult ValidateStagedBackup(string stageId);
    BackupRestoreResult RestoreStagedBackup(
        string stageId,
        bool maintenanceConfirmed,
        Action<string, int>? reportProgress = null);
}
