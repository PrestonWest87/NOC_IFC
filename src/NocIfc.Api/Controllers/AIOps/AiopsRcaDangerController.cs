using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authorization;
using NocIfc.Api.Services;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Api.Controllers.AIOps;

[ApiController]
[Route("api/v1/rca")]
[RequirePage("page.aiops-rca")]
public sealed class AiopsRcaDangerController(DangerZoneCommands dangerZone, AiopsWebSocketHub websockets) : ControllerBase
{
    [HttpPost("clear-events")]
    [RequireAction("tab.admin.danger")]
    [RequireAction("aiops.data.clear")]
    public async Task<IActionResult> ClearTimelineEvents(CancellationToken cancellationToken)
    {
        await dangerZone.ClearTimelineEventsAsync(cancellationToken);
        await websockets.BroadcastRefreshAsync(cancellationToken);
        return Ok(new { status = "ok" });
    }

    [HttpPost("nuke-alerts")]
    [RequireAction("tab.admin.danger")]
    [RequireAction("aiops.data.clear")]
    public async Task<IActionResult> ClearAlerts(CancellationToken cancellationToken)
    {
        await dangerZone.ClearActiveAlertsAsync(cancellationToken);
        await websockets.BroadcastRefreshAsync(cancellationToken);
        return Ok(new { status = "ok" });
    }
}
