using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using NocIfc.Api.Controllers;
using NocIfc.Application.Abstractions.BackupRestore;
using NocIfc.Domain.BackupRestore;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class BackupRestoreControllerTests
{
    [Fact]
    public async Task StageBackupStreamsTheFileSectionWithoutFormBuffering()
    {
        var manager = new RecordingBackupManager();
        var controller = CreateController(manager, """
            --b1
            Content-Disposition: form-data; name="note"

            ignored
            --b1
            Content-Disposition: form-data; name="file"; filename="x.nocbackup"
            Content-Type: application/octet-stream

            package-bytes
            --b1--

            """, "multipart/form-data; boundary=b1");

        var result = await controller.StageBackup();

        Assert.Equal(StatusCodes.Status202Accepted, Assert.IsType<ObjectResult>(result).StatusCode);
        Assert.Equal("package-bytes", manager.Received);
        Assert.Equal("upload-test-123", manager.OperationId);
    }

    [Fact]
    public async Task StageBackupRejectsRequestsWithoutAFileSection()
    {
        var manager = new RecordingBackupManager();
        Assert.IsType<BadRequestObjectResult>(await CreateController(manager, "raw", "application/octet-stream")
            .StageBackup());
        Assert.IsType<BadRequestObjectResult>(await CreateController(manager,
            "--b1\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nx\r\n--b1--\r\n",
            "multipart/form-data; boundary=b1").StageBackup());
        Assert.Null(manager.Received);
    }

    private static BackupRestoreController CreateController(IBackupManager manager, string body, string contentType)
    {
        var context = new DefaultHttpContext();
        context.Request.ContentType = contentType;
        context.Request.Headers["X-Backup-Upload-Id"] = "upload-test-123";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body.ReplaceLineEndings("\r\n")));
        return new BackupRestoreController(manager, null!, null!, NullLogger<BackupRestoreController>.Instance)
        {
            ControllerContext = new ControllerContext { HttpContext = context },
        };
    }

    private sealed class RecordingBackupManager : IBackupManager
    {
        public string? Received { get; private set; }
        public string? OperationId { get; private set; }

        public StagedBackupEntry StageUpload(Stream source, string? operationId = null)
        {
            OperationId = operationId;
            using var reader = new StreamReader(source);
            Received = reader.ReadToEnd();
            return new StagedBackupEntry("stage-0.nocbackup", "2026-12-01T00:00:00Z", Received.Length,
                PreparationState: "queued", PreparationMessage: "Waiting for the restore preparer.", PreparationPercent: 0);
        }
        public Task WaitForBackupOperationsIdleAsync(string operationId, CancellationToken cancellationToken) => Task.CompletedTask;

        public BackupStatus GetStatus() => throw new NotSupportedException();
        public ActiveBackup? GetActiveBackup() => null;
        public BackupEntry CreateBackup(string kind, string? reason = null, string? createdBy = null) => throw new NotSupportedException();
        public IReadOnlyList<BackupEntry> ListBackups() => throw new NotSupportedException();
        public FileStream OpenBackupRead(string backupId) => throw new NotSupportedException();
        public void DeleteBackup(string backupId) => throw new NotSupportedException();
        public IReadOnlyList<StagedBackupEntry> ListStagedBackups() => throw new NotSupportedException();
        public void DeleteStagedBackup(string stageId) => throw new NotSupportedException();
        public BackupValidationResult ValidateStagedBackup(string stageId) => throw new NotSupportedException();
        public BackupRestoreResult RestoreStagedBackup(string stageId, bool maintenanceConfirmed, Action<string, int>? reportProgress = null) =>
            throw new NotSupportedException();
    }
}
