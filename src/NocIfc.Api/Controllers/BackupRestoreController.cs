using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using ContentDispositionHeaderValue = Microsoft.Net.Http.Headers.ContentDispositionHeaderValue;
using HeaderUtilities = Microsoft.Net.Http.Headers.HeaderUtilities;
using MediaTypeHeaderValue = Microsoft.Net.Http.Headers.MediaTypeHeaderValue;
using System.Text.Json.Nodes;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Abstractions.BackupRestore;
using NocIfc.Domain.BackupRestore;
using NocIfc.Api.Services;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/admin")]
[RequirePage("page.admin")]
[RequireAction("tab.admin.backup")]
[RequireAction("backup.manage")]
public sealed class BackupRestoreController(
    IBackupManager backups,
    IBackupDataStore legacyData,
    RestoreCoordinator restores,
    ILogger<BackupRestoreController> logger) : ControllerBase
{
    [HttpGet("backup")]
    public async Task<IActionResult> GetLegacyBackup(CancellationToken cancellationToken) =>
        Ok(await legacyData.GetLegacySettingsBackupAsync(cancellationToken));

    [HttpPost("restore")]
    public async Task<IActionResult> RestoreLegacyBackup(
        [FromBody] JsonObject? body,
        CancellationToken cancellationToken)
    {
        try
        {
            await legacyData.RestoreLegacySettingsBackupAsync(body ?? new JsonObject(), cancellationToken);
            return Ok(new { status = "ok" });
        }
        catch (ArgumentException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }

    [HttpGet("export-all")]
    public async Task<IActionResult> ExportAll(CancellationToken cancellationToken) =>
        Ok(await legacyData.ExportAllTablesAsync(cancellationToken));

    [HttpPost("import-all")]
    public async Task<IActionResult> ImportAll(
        [FromBody] JsonObject? body,
        CancellationToken cancellationToken)
    {
        var data = body?.DeepClone().AsObject() ?? new JsonObject();
        var merge = false;
        if (data.TryGetPropertyValue("_merge", out var mergeNode))
        {
            if (mergeNode is not JsonValue scalar || !scalar.TryGetValue<bool>(out merge))
            {
                return BadRequest(new { detail = "_merge must be a boolean value." });
            }
            data.Remove("_merge");
        }
        try
        {
            return Ok(new
            {
                status = "ok",
                counts = await legacyData.ImportAllTablesAsync(data, merge, cancellationToken),
            });
        }
        catch (ArgumentException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }

    [HttpPost("upload-db")]
    [RequestSizeLimit(100L * 1024 * 1024 * 1024)]
    [RequestFormLimits(MultipartBodyLengthLimit = 100L * 1024 * 1024 * 1024)]
    public async Task<IActionResult> UploadDatabaseRows(
        [FromForm] IFormFile? file,
        CancellationToken cancellationToken)
    {
        if (file is null || !file.FileName.EndsWith(".db", StringComparison.Ordinal))
        {
            return BadRequest(new { detail = "Uploaded file must have a .db extension." });
        }
        var maxBytes = backups.GetStatus().MaxBytes;
        if (file.Length <= 0 || file.Length > maxBytes)
        {
            return BadRequest(new { detail = "Uploaded database file is empty or exceeds BACKUP_MAX_BYTES." });
        }
        var temporary = Path.Combine(Path.GetTempPath(), $"noc-ifc-import-{Guid.NewGuid():N}.db");
        try
        {
            await using (var destination = new FileStream(
                temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024, FileOptions.WriteThrough))
            {
                if (!OperatingSystem.IsWindows())
                {
                    System.IO.File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                await file.CopyToAsync(destination, cancellationToken);
                await destination.FlushAsync(cancellationToken);
            }
            var counts = await legacyData.ImportDatabaseRowsAsync(temporary, cancellationToken);
            return Ok(new { status = "ok", counts });
        }
        catch (Exception exception) when (exception is ArgumentException or Microsoft.Data.Sqlite.SqliteException)
        {
            return BadRequest(new { detail = $"Database import failed: {exception.Message}" });
        }
        finally
        {
            System.IO.File.Delete(temporary);
        }
    }

    [HttpGet("backups/status")]
    public IActionResult GetStatus()
    {
        try
        {
            return Ok(BackupStatusResponse.From(backups.GetStatus()));
        }
        catch (BackupException exception)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { detail = exception.Message });
        }
    }

    [HttpGet("backups")]
    public IActionResult GetBackups() => Ok(new
    {
        backups = backups.ListBackups().Select(BackupEntryResponse.From).ToArray(),
    });

    [HttpPost("backups")]
    public IActionResult CreateBackup()
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null) return Unauthorized();
        var timer = Stopwatch.StartNew();
        var traceId = HttpContext.TraceIdentifier;
        logger.LogInformation("Manual backup HTTP request started http_trace_id={HttpTraceId}", traceId);
        try
        {
            var backup = backups.CreateBackup("manual", createdBy: user.Username);
            logger.LogInformation("Manual backup HTTP request completed http_trace_id={HttpTraceId} backup_id={BackupId} encrypted_bytes={EncryptedBytes} table_count={TableCount} elapsed_ms={ElapsedMs}",
                traceId, backup.Id, backup.SizeBytes, backup.TableCount, timer.ElapsedMilliseconds);
            return Ok(BackupEntryResponse.From(backup));
        }
        catch (BackupException exception)
        {
            logger.LogWarning(exception, "Manual backup HTTP request rejected http_trace_id={HttpTraceId} elapsed_ms={ElapsedMs}",
                traceId, timer.ElapsedMilliseconds);
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { detail = exception.Message });
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Manual backup HTTP request failed http_trace_id={HttpTraceId} elapsed_ms={ElapsedMs}",
                traceId, timer.ElapsedMilliseconds);
            throw;
        }
    }

    [HttpGet("backups/{backupId}/download")]
    public IActionResult DownloadBackup(string backupId)
    {
        try
        {
            var stream = backups.OpenBackupRead(backupId);
            var timer = Stopwatch.StartNew();
            var bytes = stream.Length;
            logger.LogInformation("Backup download started backup_id={BackupId} bytes={Bytes} http_trace_id={HttpTraceId}",
                backupId, bytes, HttpContext.TraceIdentifier);
            Response.OnCompleted(() =>
            {
                logger.LogInformation("Backup download response completed backup_id={BackupId} bytes={Bytes} elapsed_ms={ElapsedMs} http_trace_id={HttpTraceId}",
                    backupId, bytes, timer.ElapsedMilliseconds, HttpContext.TraceIdentifier);
                return Task.CompletedTask;
            });
            Response.Headers.CacheControl = "no-store";
            Response.Cookies.Delete("noc_backup_download", CookieOptionsFor(backupId));
            return File(stream, "application/octet-stream", backupId, enableRangeProcessing: false);
        }
        catch (BackupException exception)
        {
            return NotFound(new { detail = exception.Message });
        }
    }

    [HttpPost("backups/{backupId}/download-link")]
    public IActionResult CreateDownloadLink(string backupId)
    {
        var token = AuthenticatedUserContext.GetToken(HttpContext);
        if (string.IsNullOrWhiteSpace(token)) return Unauthorized();
        try
        {
            using var stream = backups.OpenBackupRead(backupId);
            Response.Cookies.Append("noc_backup_download", token, CookieOptionsFor(backupId));
            return Ok(new { url = $"/api/v1/admin/backups/{Uri.EscapeDataString(backupId)}/download" });
        }
        catch (BackupException exception)
        {
            return NotFound(new { detail = exception.Message });
        }
    }

    [HttpDelete("backups/{backupId}")]
    public IActionResult DeleteBackup(string backupId)
    {
        try
        {
            backups.DeleteBackup(backupId);
            return Ok(new { status = "deleted" });
        }
        catch (BackupException exception)
        {
            return BadRequest(new { detail = exception.Message });
        }
    }

    [HttpGet("backups/staged")]
    public IActionResult GetStagedBackups() => Ok(new
    {
        backups = backups.ListStagedBackups().Select(StagedBackupEntryResponse.From).ToArray(),
    });

    // Reads the multipart body directly: binding IFormFile would first buffer the whole upload to
    // ASPNETCORE_TEMP, adding a full extra write (and its disk space) before staging even starts.
    [HttpPost("backups/staged")]
    [RequestSizeLimit(100L * 1024 * 1024 * 1024)]
    public async Task<IActionResult> StageBackup()
    {
        var cancellationToken = HttpContext.RequestAborted;
        var timer = Stopwatch.StartNew();
        var httpTraceId = HttpContext.TraceIdentifier;
        var uploadId = DiagnosticUploadId(Request.Headers["X-Backup-Upload-Id"].ToString(), httpTraceId);
        logger.LogInformation(
            "Backup upload HTTP request started upload_id={UploadId} http_trace_id={HttpTraceId} content_length_bytes={ContentLengthBytes} content_type={ContentType}",
            uploadId, httpTraceId, Request.ContentLength, Request.ContentType);
        if (!MediaTypeHeaderValue.TryParse(Request.ContentType, out var contentType)
            || !contentType.MediaType.Equals("multipart/form-data", StringComparison.OrdinalIgnoreCase)
            || HeaderUtilities.RemoveQuotes(contentType.Boundary).Value is not { Length: > 0 } boundary)
        {
            logger.LogWarning("Backup upload request rejected for invalid content type upload_id={UploadId} elapsed_ms={ElapsedMs}",
                uploadId, timer.ElapsedMilliseconds);
            return BadRequest(new { detail = "A backup file is required." });
        }
        try
        {
            var reader = new MultipartReader(boundary, Request.Body);
            var sectionNumber = 0;
            for (var section = await reader.ReadNextSectionAsync(cancellationToken); section is not null;
                section = await reader.ReadNextSectionAsync(cancellationToken))
            {
                sectionNumber++;
                if (!ContentDispositionHeaderValue.TryParse(section.ContentDisposition, out var disposition)
                    || HeaderUtilities.RemoveQuotes(disposition.Name).Value != "file")
                {
                    logger.LogDebug("Backup upload ignored multipart section upload_id={UploadId} section_number={SectionNumber}",
                        uploadId, sectionNumber);
                    continue;
                }
                // The backup manager streams synchronously; one administrator upload may hold a thread.
                if (HttpContext.Features.Get<IHttpBodyControlFeature>() is { } bodyControl) bodyControl.AllowSynchronousIO = true;
                logger.LogInformation("Backup upload file section received upload_id={UploadId} http_trace_id={HttpTraceId} section_number={SectionNumber}",
                    uploadId, httpTraceId, sectionNumber);
                var staged = backups.StageUpload(section.Body, uploadId);
                logger.LogInformation(
                    "Backup upload HTTP request completed upload_id={UploadId} http_trace_id={HttpTraceId} stage_id={StageId} file_bytes={FileBytes} table_count={TableCount} elapsed_ms={ElapsedMs}",
                    uploadId, httpTraceId, staged.StageId, staged.SizeBytes, staged.TableCount, timer.ElapsedMilliseconds);
                return StatusCode(StatusCodes.Status202Accepted, StagedBackupEntryResponse.From(staged));
            }
            logger.LogWarning("Backup upload request contains no file section upload_id={UploadId} elapsed_ms={ElapsedMs}",
                uploadId, timer.ElapsedMilliseconds);
            return BadRequest(new { detail = "A backup file is required." });
        }
        catch (BackupException exception)
        {
            logger.LogWarning(exception, "Backup upload rejected upload_id={UploadId} elapsed_ms={ElapsedMs}",
                uploadId, timer.ElapsedMilliseconds);
            return BadRequest(new { detail = exception.Message });
        }
        catch (InvalidDataException exception)
        {
            logger.LogWarning(exception, "Backup upload multipart parsing failed upload_id={UploadId} elapsed_ms={ElapsedMs}",
                uploadId, timer.ElapsedMilliseconds);
            return BadRequest(new { detail = "The upload is not a valid multipart form." });
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Backup upload request failed upload_id={UploadId} http_trace_id={HttpTraceId} elapsed_ms={ElapsedMs}",
                uploadId, httpTraceId, timer.ElapsedMilliseconds);
            throw;
        }
    }

    private static string DiagnosticUploadId(string? value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 64
            || value.Any(character => !char.IsAsciiLetterOrDigit(character) && character is not '-' and not '_'))
        {
            return fallback;
        }
        return value;
    }

    [HttpDelete("backups/staged/{stageId}")]
    public IActionResult DeleteStagedBackup(string stageId)
    {
        try
        {
            backups.DeleteStagedBackup(stageId);
            return Ok(new { status = "deleted" });
        }
        catch (BackupException exception)
        {
            return NotFound(new { detail = exception.Message });
        }
    }

    [HttpPost("backups/staged/{stageId}/restore")]
    public async Task<IActionResult> StartRestore(string stageId)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null) return Unauthorized();
        var timer = Stopwatch.StartNew();
        var httpTraceId = HttpContext.TraceIdentifier;
        logger.LogInformation("Restore HTTP request received stage_id={StageId} http_trace_id={HttpTraceId}",
            stageId, httpTraceId);
        try
        {
            var restoreId = await restores.StartRestoreAsync(stageId, user.Username);
            logger.LogInformation("Restore HTTP request accepted stage_id={StageId} restore_id={RestoreId} http_trace_id={HttpTraceId} elapsed_ms={ElapsedMs}",
                stageId, restoreId, httpTraceId, timer.ElapsedMilliseconds);
            return Accepted(new { status = "started", restore_id = restoreId });
        }
        catch (BackupException exception)
        {
            logger.LogWarning(exception, "Restore request rejected stage_id={StageId} http_trace_id={HttpTraceId} elapsed_ms={ElapsedMs}",
                stageId, httpTraceId, timer.ElapsedMilliseconds);
            return NotFound(new { detail = exception.Message });
        }
        catch (RestoreInProgressException exception)
        {
            logger.LogWarning(exception, "Concurrent restore request rejected stage_id={StageId} http_trace_id={HttpTraceId} elapsed_ms={ElapsedMs}",
                stageId, httpTraceId, timer.ElapsedMilliseconds);
            return Conflict(new { detail = exception.Message });
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Restore request failed before background task start stage_id={StageId} http_trace_id={HttpTraceId} elapsed_ms={ElapsedMs}",
                stageId, httpTraceId, timer.ElapsedMilliseconds);
            return StatusCode(StatusCodes.Status500InternalServerError,
                new { detail = "Unable to start the restore service." });
        }
    }

    private CookieOptions CookieOptionsFor(string backupId)
    {
        var secure = Request.IsHttps || string.Equals(
            Request.Headers["X-Forwarded-Proto"].ToString(), "https", StringComparison.OrdinalIgnoreCase);
        return new CookieOptions
        {
            Path = $"/api/v1/admin/backups/{backupId}/download",
            MaxAge = TimeSpan.FromSeconds(60),
            HttpOnly = true,
            Secure = secure,
            SameSite = SameSiteMode.Strict,
        };
    }
}
