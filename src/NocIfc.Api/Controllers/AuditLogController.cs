using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/audit-log")]
public sealed class AuditLogController(AuditLogCommands commands, AuditLogQueries queries) : ControllerBase
{
    [HttpPost("access")]
    public async Task<IActionResult> RecordAccess([FromBody] AuditPageVisitRequest request, CancellationToken cancellationToken)
    {
        var actor = AuthenticatedUserContext.GetUser(HttpContext);
        if (actor is null)
        {
            return PermissionResponses.Unauthenticated();
        }

        try
        {
            await commands.RecordPageViewAsync(actor, request.ToInput(), cancellationToken);
            return NoContent();
        }
        catch (AuditPermissionDeniedException exception)
        {
            return PermissionResponses.Denied(exception.Permission, exception.Scope);
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpGet]
    [RequirePage("Settings & Admin")]
    [RequireAction("Tab: Settings -> Audit Log")]
    public async Task<IActionResult> GetPage(
        [FromQuery(Name = "before_id")] int? beforeId,
        [FromQuery] int limit = AuditLogQueries.DefaultPageSize,
        [FromQuery(Name = "category")] string[]? categories = null,
        [FromQuery(Name = "actor_user_id")] int? actorUserId = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var filter = new AuditLogFilter(categories ?? [], actorUserId);
            return Ok(AuditLogPageResponse.From(await queries.GetPageAsync(beforeId, limit, filter, cancellationToken)));
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }
}
