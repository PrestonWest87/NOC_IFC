using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Contracts;
using NocIfc.Application.Abstractions.BackupRestore;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/restore-status")]
public sealed class RestoreStatusController(IRestoreMaintenanceControl control) : ControllerBase
{
    [HttpGet("active")]
    public IActionResult GetActiveStatus()
    {
        var active = control.GetActiveRestore();
        if (active is null)
        {
            return control.MaintenanceRequested
                ? Ok(new
                {
                    active = true,
                    state = "quiescing",
                    message = "Database maintenance is active; service may be temporarily unavailable.",
                    percent = (int?)null,
                })
                : Ok(new { active = false });
        }
        var status = control.GetRestoreStatus(active.RestoreId);
        return Ok(new
        {
            active = true,
            state = status?.State ?? active.State,
            message = status?.Message ?? "A database restore is underway.",
            percent = status?.Percent,
        });
    }

    [HttpPost]
    public IActionResult GetStatus([FromBody] JsonObject? body)
    {
        var restoreId = body?["restore_id"] is JsonValue value && value.TryGetValue<string>(out var id)
            ? id
            : "";
        var status = control.GetRestoreStatus(restoreId);
        return status is null
            ? NotFound(new { detail = "Restore status not found." })
            : Ok(RestoreStatusResponse.From(status));
    }
}
