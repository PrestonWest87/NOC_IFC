using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using System.Text.Json;

namespace NocIfc.Api.Validation;

public static class FastApiValidationResponseFactory
{
    public static IActionResult Create(ActionContext context)
    {
        var parameters = context.ActionDescriptor.Parameters.OfType<ControllerParameterDescriptor>().ToArray();
        var invalidEntries = context.ModelState
            .Where(entry => entry.Value?.Errors.Count > 0)
            .ToArray();
        var details = invalidEntries
            .SelectMany(entry => entry.Value!.Errors.Select(error =>
            {
                var parameter = parameters.FirstOrDefault(candidate =>
                    string.Equals(entry.Key, candidate.Name, StringComparison.OrdinalIgnoreCase)
                    || entry.Key.StartsWith(candidate.Name + ".", StringComparison.OrdinalIgnoreCase));
                var source = parameter?.BindingInfo?.BindingSource;
                var location = source == BindingSource.Query ? "query"
                    : source == BindingSource.Path ? "path"
                    : source == BindingSource.Header ? "header"
                    : "body";
                var field = parameter is not null && entry.Key.Length > parameter.Name.Length
                    ? entry.Key[(parameter.Name.Length + 1)..]
                    : location == "body" ? entry.Key : parameter?.Name ?? entry.Key;
                var locationFields = field.Split('.', StringSplitOptions.RemoveEmptyEntries)
                    .Select(JsonNamingPolicy.SnakeCaseLower.ConvertName);
                var message = error.Exception is JsonException
                    ? "JSON decode error"
                    : string.IsNullOrWhiteSpace(error.ErrorMessage)
                        ? "Input should be a valid value"
                        : error.ErrorMessage;
                return new
                {
                    type = error.Exception is JsonException ? "json_invalid" : "value_error",
                    loc = new object[] { location }.Concat(locationFields.Cast<object>()).ToArray(),
                    msg = message,
                    input = entry.Value.AttemptedValue,
                };
            }))
            .ToArray();
        var route = context.ActionDescriptor.RouteValues;
        if (route.TryGetValue("controller", out var controller)
            && route.TryGetValue("action", out var action)
            && controller == "BackupRestore" && action == "StageBackup")
        {
            var request = context.HttpContext.Request;
            var uploadId = request.Headers["X-Backup-Upload-Id"].ToString();
            if (uploadId.Length > 64 || uploadId.Any(character => !char.IsAsciiLetterOrDigit(character) && character is not '-' and not '_'))
            {
                uploadId = "";
            }
            var errors = invalidEntries.Select(entry => new
            {
                field = entry.Key,
                errors = entry.Value!.Errors.Select(error => new
                {
                    message = error.ErrorMessage,
                    exception_type = error.Exception?.GetType().Name,
                }).ToArray(),
            }).ToArray();
            var logger = context.HttpContext.RequestServices
                .GetRequiredService<ILoggerFactory>()
                .CreateLogger("NocIfc.Api.Validation.BackupRestoreUpload");
            logger.LogWarning(
                "Backup upload rejected during model binding upload_id={UploadId} http_trace_id={HttpTraceId} content_length_bytes={ContentLengthBytes} content_type={ContentType} model_errors={ModelErrors}",
                uploadId.Length == 0 ? null : uploadId, context.HttpContext.TraceIdentifier,
                request.ContentLength, request.ContentType, JsonSerializer.Serialize(errors));
        }
        return new UnprocessableEntityObjectResult(new { detail = details });
    }
}
