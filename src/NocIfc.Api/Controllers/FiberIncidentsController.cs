using System.Globalization;
using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Settings;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/fiber-incidents")]
[RequirePage("Fiber Incident Console")]
public sealed class FiberIncidentsController(
    FiberIncidentCommands incidents,
    FiberIncidentBoardQueries board,
    FiberIncidentResponseCommands response,
    FiberIncidentTimelineCommands timeline,
    IncidentCommunicationCommands communications,
    FiberIncidentClosureCommands closure,
    SettingsReferenceDirectoryCommands directories,
    IFiberNetworkProvider network) : ControllerBase
{
    [HttpGet("active-board")]
    public async Task<IActionResult> GetActiveBoard(CancellationToken cancellationToken) =>
        Ok(FiberIncidentBoardResponse.From(await board.GetAsync(cancellationToken)));

    [HttpGet("crew-identities")]
    public async Task<IActionResult> GetCrewIdentities(CancellationToken cancellationToken) =>
        Ok(await response.GetCrewIdentitiesAsync(cancellationToken));

    [HttpPost("crew-identities")]
    [RequireAction("Action: Manage Fiber Incidents")]
    public Task<IActionResult> CreateCrewIdentity(
        [FromBody] CreateIncidentCrewIdentityRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(await response.CreateCrewIdentityAsync(request.ToInput(), user, cancellationToken)));

    [HttpGet("reference-data/network-orders")]
    public async Task<IActionResult> GetNetworkOrders(CancellationToken cancellationToken) =>
        Ok(await directories.GetNetworkOrdersAsync(cancellationToken));

    [HttpGet("reference-data/email-contacts")]
    [RequireAction("Action: Send Fiber Incident Updates")]
    public async Task<IActionResult> GetEmailContacts([FromQuery] string? circuitIds, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(circuitIds))
        {
            return Ok(Array.Empty<FiberEmailContactEntry>());
        }

        var ids = new List<int>();
        foreach (var value in circuitIds.Split(',', StringSplitOptions.TrimEntries))
        {
            if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var id) || id <= 0)
            {
                return UnprocessableEntity(new { detail = "circuitIds must be comma-separated positive row ids." });
            }
            ids.Add(id);
        }
        if (ids.Count > 250)
        {
            return UnprocessableEntity(new { detail = "At most 250 circuitIds may be requested." });
        }
        if (ids.Distinct().Count() != ids.Count)
        {
            return UnprocessableEntity(new { detail = "circuitIds must not contain duplicates." });
        }

        var orders = await directories.GetNetworkOrdersAsync(cancellationToken);
        var rowsById = orders.ToDictionary(row => row.Id);
        if (ids.Any(id => !rowsById.ContainsKey(id)))
        {
            return UnprocessableEntity(new { detail = "One or more circuitIds do not exist." });
        }
        var companies = ids.Select(id => rowsById[id].Company).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var contacts = (await directories.GetFiberAsync(cancellationToken))
            .Where(contact => companies.Contains(contact.Company))
            .ToArray();
        return Ok(contacts);
    }

    [HttpGet("network-layer")]
    public async Task<IActionResult> GetNetworkLayer([FromQuery] string? bbox, CancellationToken cancellationToken)
    {
        if (!TryParseBounds(bbox, out var bounds))
        {
            return UnprocessableEntity(new { detail = "bbox must be west,south,east,north in finite WGS 84 coordinates." });
        }

        var result = await network.GetLayerAsync(bounds, cancellationToken);
        if (!result.Succeeded)
        {
            return GisUnavailable(result.Failure, result.ErrorCode);
        }

        Response.Headers["X-Source-Revision"] = result.Value!.SourceRevision;
        Response.Headers["X-Source-Retrieved-At"] = result.Value.RetrievedAtUtc.ToString("O", CultureInfo.InvariantCulture);
        return Content(result.Value.GeoJson, "application/geo+json");
    }

    [HttpPost]
    [RequireAction("Action: Create Fiber Incidents")]
    public Task<IActionResult> Create(
        [FromBody] CreateFiberIncidentRequest request,
        CancellationToken cancellationToken) =>
        Write(async user =>
        {
            var detail = await incidents.CreateAsync(request.ToInput(), user, cancellationToken);
            return StatusCode(StatusCodes.Status201Created,
                FiberIncidentDetailResponse.From(detail));
        });

    [HttpPost("{incidentId:int}/crews")]
    [RequireAction("Action: Manage Fiber Incidents")]
    public Task<IActionResult> AssignCrew(
        int incidentId,
        [FromBody] AssignIncidentCrewRequest request,
        CancellationToken cancellationToken) =>
        Write(async user =>
        {
            var crewIdentityId = request.CrewIdentityId
                ?? throw new ArgumentException("crewIdentityId is required.");
            var detail = await response.AssignCrewAsync(incidentId, crewIdentityId, user, cancellationToken);
            return Ok(FiberIncidentDetailResponse.From(detail));
        });

    [HttpPost("{incidentId:int}/crews/{assignmentId:int}/milestones")]
    [RequireAction("Action: Manage Fiber Incidents")]
    public Task<IActionResult> RecordCrewMilestone(
        int incidentId,
        int assignmentId,
        [FromBody] CrewMilestoneRequest request,
        CancellationToken cancellationToken) =>
        Write(async user =>
        {
            var detail = await response.RecordMilestoneAsync(
                incidentId, assignmentId, request.Milestone, request.ToInput(), user, cancellationToken);
            return Ok(FiberIncidentDetailResponse.From(detail));
        });

    [HttpPost("{incidentId:int}/routes")]
    [RequireAction("Action: Manage Fiber Incidents")]
    public Task<IActionResult> AddRoute(
        int incidentId,
        [FromBody] AdditionalIncidentRouteRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(FiberIncidentDetailResponse.From(await response.AddRouteAsync(
            incidentId, request.StartSpliceId, request.EndSpliceId, user, cancellationToken))));

    [HttpPost("{incidentId:int}/sections/restore-range")]
    [RequireAction("Action: Manage Fiber Incidents")]
    public Task<IActionResult> RestoreRange(
        int incidentId,
        [FromBody] RestoreIncidentRangeRequest request,
        CancellationToken cancellationToken) =>
        Write(async user =>
        {
            var routeSnapshotId = request.RouteSnapshotId
                ?? throw new ArgumentException("routeSnapshotId is required.");
            var detail = await response.RestoreRangeAsync(
                incidentId, routeSnapshotId, request.StartSpliceId, request.EndSpliceId, user, cancellationToken);
            return Ok(FiberIncidentDetailResponse.From(detail));
        });

    [HttpPost("{incidentId:int}/timeline")]
    [RequireAction("Action: Manage Fiber Incidents")]
    public Task<IActionResult> AddNote(
        int incidentId,
        [FromBody] IncidentNoteRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(FiberIncidentDetailResponse.From(await timeline.AddNoteAsync(
            incidentId, request.Body, user, cancellationToken))));

    [HttpGet("{incidentId:int}/communications")]
    [RequireAction("Action: Send Fiber Incident Updates")]
    public async Task<IActionResult> GetCommunications(int incidentId, CancellationToken cancellationToken) =>
        Ok((await communications.GetAsync(incidentId, cancellationToken)).Select(IncidentCommunicationResponse.From).ToArray());

    [HttpPost("{incidentId:int}/communications")]
    [RequireAction("Action: Send Fiber Incident Updates")]
    public Task<IActionResult> CreateCommunication(int incidentId, CancellationToken cancellationToken) =>
        Write(async user => StatusCode(StatusCodes.Status201Created, IncidentCommunicationResponse.From(
            await communications.CreateDraftAsync(incidentId, user, cancellationToken))));

    [HttpPut("{incidentId:int}/communications/{communicationId:int}")]
    [RequireAction("Action: Send Fiber Incident Updates")]
    public Task<IActionResult> UpdateCommunication(
        int incidentId,
        int communicationId,
        [FromBody] IncidentCommunicationUpdateRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(IncidentCommunicationResponse.From(await communications.UpdateDraftAsync(
            incidentId, communicationId, request.ToInput(), user, cancellationToken))));

    [HttpPost("{incidentId:int}/communications/{communicationId:int}/send")]
    [RequireAction("Action: Send Fiber Incident Updates")]
    public Task<IActionResult> SendCommunication(
        int incidentId,
        int communicationId,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(IncidentCommunicationResponse.From(await communications.SendAsync(
            incidentId, communicationId, user, cancellationToken))));

    [HttpPost("{incidentId:int}/close")]
    [RequireAction("Action: Close Fiber Incidents")]
    public Task<IActionResult> Close(
        int incidentId,
        [FromBody] CloseFiberIncidentRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(FiberIncidentClosureResponse.From(await closure.CloseAsync(
            incidentId, request.ToInput(), user, cancellationToken))));

    [HttpGet("history")]
    public async Task<IActionResult> GetHistory(
        [FromQuery] int? beforeId,
        [FromQuery] int limit = 100,
        CancellationToken cancellationToken = default)
    {
        try
        {
            return Ok(await closure.GetHistoryAsync(beforeId, limit, cancellationToken));
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpGet("{incidentId:int}/artifacts/kmz")]
    public async Task<IActionResult> DownloadKmz(int incidentId, CancellationToken cancellationToken)
    {
        try
        {
            var artifact = await closure.GetArtifactAsync(incidentId, cancellationToken);
            if (artifact is null) return NotFound(new { detail = "KMZ artifact not found." });
            if (artifact.Status != "READY" || artifact.ContentBytes is null)
            {
                return Conflict(new { detail = new { code = "artifact_unavailable", message = $"KMZ artifact is {artifact.Status.ToLowerInvariant()}." } });
            }
            Response.Headers["Cache-Control"] = "no-store";
            return File(artifact.ContentBytes, artifact.MediaType, artifact.FileName);
        }
        catch (KeyNotFoundException exception)
        {
            return NotFound(new { detail = exception.Message });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("{incidentId:int}/artifacts/kmz/retry")]
    [RequireAction("Action: Close Fiber Incidents")]
    public Task<IActionResult> RetryKmz(int incidentId, CancellationToken cancellationToken) =>
        Write(async user => Ok(IncidentArtifactResponse.From(await closure.RetryKmzAsync(incidentId, user, cancellationToken))));

    [HttpGet("{incidentId:int}")]
    public async Task<IActionResult> Get(int incidentId, CancellationToken cancellationToken)
    {
        if (incidentId <= 0)
        {
            return UnprocessableEntity(new { detail = "incidentId must be a positive integer." });
        }
        var detail = await incidents.GetAsync(incidentId, cancellationToken);
        if (detail is null) return NotFound(new { detail = "Fiber incident not found." });
        var artifact = await closure.GetArtifactAsync(incidentId, cancellationToken);
        return Ok(FiberIncidentDetailResponse.From(detail, artifact));
    }

    private async Task<IActionResult> Write(Func<AuthenticatedUser, Task<IActionResult>> action)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            return await action(user);
        }
        catch (KeyNotFoundException exception)
        {
            return NotFound(new { detail = exception.Message });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
        catch (FiberIncidentUnavailableException exception)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new
            {
                detail = new { code = exception.ErrorCode, message = exception.Message },
            });
        }
        catch (InvalidOperationException exception)
        {
            return Conflict(new { detail = exception.Message });
        }
    }

    private IActionResult GisUnavailable(FiberNetworkFailure failure, string? errorCode) =>
        StatusCode(StatusCodes.Status503ServiceUnavailable, new
        {
            detail = new
            {
                code = errorCode ?? failure.ToString(),
                message = "The fiber GIS source is not currently available.",
            },
        });

    private static bool TryParseBounds(string? value, out FiberNetworkBounds bounds)
    {
        bounds = default!;
        var parts = value?.Split(',', StringSplitOptions.TrimEntries);
        if (parts is not { Length: 4 }) return false;
        if (!double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var west)
            || !double.TryParse(parts[1], NumberStyles.Float, CultureInfo.InvariantCulture, out var south)
            || !double.TryParse(parts[2], NumberStyles.Float, CultureInfo.InvariantCulture, out var east)
            || !double.TryParse(parts[3], NumberStyles.Float, CultureInfo.InvariantCulture, out var north)
            || !double.IsFinite(west) || !double.IsFinite(south) || !double.IsFinite(east) || !double.IsFinite(north)
            || west < -180 || east > 180 || south < -90 || north > 90 || west >= east || south >= north)
        {
            return false;
        }
        bounds = new FiberNetworkBounds(west, south, east, north);
        return true;
    }
}
