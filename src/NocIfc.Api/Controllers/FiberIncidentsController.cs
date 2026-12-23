using System.Globalization;
using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Api.Services;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Settings;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/fiber-incidents")]
[RequirePage("page.fiber-incidents")]
public sealed class FiberIncidentsController(
    FiberIncidentCommands incidents,
    FiberIncidentBoardQueries board,
    FiberIncidentResponseCommands response,
    FiberIncidentTimelineCommands timeline,
    IncidentCommunicationCommands communications,
    FiberIncidentClosureCommands closure,
    SettingsReferenceDirectoryCommands directories,
    IFiberNetworkProvider network,
    IFiberIncidentBriefGenerationTrigger briefGeneration) : ControllerBase
{
    [HttpGet("active-board")]
    public async Task<IActionResult> GetActiveBoard(CancellationToken cancellationToken) =>
        Ok(FiberIncidentBoardResponse.From(await board.GetAsync(cancellationToken)));

    [HttpGet("companies")]
    public async Task<IActionResult> GetCompanies(CancellationToken cancellationToken) =>
        Ok(await response.GetCompaniesAsync(cancellationToken));

    [HttpPost("companies")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> CreateCompany(
        [FromBody] IncidentCompanyRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => StatusCode(StatusCodes.Status201Created,
            await response.CreateCompanyAsync(request.ToInput(), user, cancellationToken)));

    [HttpPut("companies/{companyId:int}")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> UpdateCompany(
        int companyId,
        [FromBody] IncidentCompanyRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(await response.UpdateCompanyAsync(companyId, request.ToInput(), user, cancellationToken)));

    [HttpDelete("companies/{companyId:int}")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> DeleteCompany(int companyId, CancellationToken cancellationToken) =>
        Write(async user =>
        {
            await response.DeleteCompanyAsync(companyId, user, cancellationToken);
            return NoContent();
        });

    [HttpPost("companies/{companyId:int}/crew-types")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> CreateCrewType(
        int companyId,
        [FromBody] IncidentCrewTypeRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => StatusCode(StatusCodes.Status201Created,
            await response.CreateCrewTypeAsync(companyId, request.ToInput(), user, cancellationToken)));

    [HttpPut("companies/{companyId:int}/crew-types/{crewTypeId:int}")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> UpdateCrewType(
        int companyId,
        int crewTypeId,
        [FromBody] IncidentCrewTypeRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(await response.UpdateCrewTypeAsync(
            companyId, crewTypeId, request.ToInput(), user, cancellationToken)));

    [HttpDelete("companies/{companyId:int}/crew-types/{crewTypeId:int}")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> DeleteCrewType(int companyId, int crewTypeId, CancellationToken cancellationToken) =>
        Write(async user =>
        {
            await response.DeleteCrewTypeAsync(companyId, crewTypeId, user, cancellationToken);
            return NoContent();
        });

    [HttpGet("reference-data/network-orders")]
    public async Task<IActionResult> GetNetworkOrders(CancellationToken cancellationToken) =>
        Ok(await directories.GetNetworkOrdersAsync(cancellationToken));

    [HttpGet("reference-data/email-contacts")]
    [RequireAction("fiber.incidents.communications.send")]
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
            return NetworkSourceUnavailable(result.Failure, result.ErrorCode);
        }

        Response.Headers["X-Source-Revision"] = result.Value!.SourceRevision;
        Response.Headers["X-Source-Retrieved-At"] = result.Value.RetrievedAtUtc.ToString("O", CultureInfo.InvariantCulture);
        return Content(result.Value.GeoJson, "application/geo+json");
    }

    [HttpGet("route-preview")]
    public Task<IActionResult> PreviewRoute([FromQuery] string? start, [FromQuery] string? end, CancellationToken cancellationToken) =>
        Write(async _ =>
        {
            var preview = await incidents.PreviewRouteAsync(start, end, cancellationToken);
            var route = preview.Route;
            return Ok(new
            {
                status = preview.Status,
                message = preview.Message,
                spanCount = route?.Spans.Count ?? 0,
                totalMeasuredLengthM = route?.TotalMeasuredLengthM,
                spans = route?.Spans.Select(span => new { name = span.Name, geometry = span.GeometryGeoJson, measuredLengthM = span.MeasuredLengthM }).ToArray() ?? [],
                // Route points are ordered: the first is the start endpoint and the last the end.
                startGeometry = route?.Points.FirstOrDefault()?.GeometryGeoJson,
                endGeometry = route?.Points.LastOrDefault()?.GeometryGeoJson,
            });
        });

    [HttpPost]
    [RequireAction("fiber.incidents.create")]
    public Task<IActionResult> Create(
        [FromBody] CreateFiberIncidentRequest request,
        CancellationToken cancellationToken) =>
        Write(async user =>
        {
            var detail = await incidents.CreateAsync(request.ToInput(), user, cancellationToken);
            return StatusCode(StatusCodes.Status201Created,
                FiberIncidentDetailResponse.From(detail));
        });

    [HttpPost("{incidentId:int}/crew-groups")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> AssignCrewGroup(
        int incidentId,
        [FromBody] CreateIncidentCrewGroupRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => StatusCode(StatusCodes.Status201Created,
            FiberIncidentDetailResponse.From(await response.AssignCrewGroupAsync(
                incidentId, request.ToInput(), user, cancellationToken))));

    [HttpPut("{incidentId:int}/crew-groups/{crewGroupId:int}")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> UpdateCrewGroup(
        int incidentId,
        int crewGroupId,
        [FromBody] UpdateIncidentCrewGroupRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(FiberIncidentDetailResponse.From(await response.UpdateCrewGroupAsync(
            incidentId, crewGroupId, request.ToInput(), user, cancellationToken))));

    [HttpPost("{incidentId:int}/crew-groups/{crewGroupId:int}/milestones")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> RecordCrewGroupMilestone(
        int incidentId,
        int crewGroupId,
        [FromBody] CrewGroupMilestoneRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(FiberIncidentDetailResponse.From(await response.RecordCrewGroupMilestoneAsync(
            incidentId, crewGroupId, request.Milestone, user, cancellationToken))));

    [HttpPost("{incidentId:int}/circuits")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> AddCircuits(
        int incidentId,
        [FromBody] AddIncidentCircuitsRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(FiberIncidentDetailResponse.From(await incidents.AddCircuitsAsync(
            incidentId, request.CircuitIds, user, cancellationToken))));

    [HttpPost("{incidentId:int}/routes")]
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> AddRoute(
        int incidentId,
        [FromBody] AdditionalIncidentRouteRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(FiberIncidentDetailResponse.From(await response.AddRouteAsync(
            incidentId, request.StartSpliceId, request.EndSpliceId, user, cancellationToken))));

    [HttpPost("{incidentId:int}/sections/restore-range")]
    [RequireAction("fiber.incidents.manage")]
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
    [RequireAction("fiber.incidents.manage")]
    public Task<IActionResult> AddNote(
        int incidentId,
        [FromBody] IncidentNoteRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(FiberIncidentDetailResponse.From(await timeline.AddNoteAsync(
            incidentId, request.Body, user, cancellationToken))));

    [HttpGet("{incidentId:int}/communications")]
    [RequireAction("fiber.incidents.communications.send")]
    public async Task<IActionResult> GetCommunications(int incidentId, CancellationToken cancellationToken) =>
        Ok((await communications.GetAsync(incidentId, cancellationToken)).Select(IncidentCommunicationResponse.From).ToArray());

    [HttpPost("{incidentId:int}/communications")]
    [RequireAction("fiber.incidents.communications.send")]
    public Task<IActionResult> CreateCommunication(int incidentId, CancellationToken cancellationToken) =>
        Write(async user => StatusCode(StatusCodes.Status201Created, IncidentCommunicationResponse.From(
            await communications.CreateDraftAsync(incidentId, user, cancellationToken))));

    [HttpPut("{incidentId:int}/communications/{communicationId:int}")]
    [RequireAction("fiber.incidents.communications.send")]
    public Task<IActionResult> UpdateCommunication(
        int incidentId,
        int communicationId,
        [FromBody] IncidentCommunicationUpdateRequest request,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(IncidentCommunicationResponse.From(await communications.UpdateDraftAsync(
            incidentId, communicationId, request.ToInput(), user, cancellationToken))));

    [HttpPost("{incidentId:int}/communications/{communicationId:int}/send")]
    [RequireAction("fiber.incidents.communications.send")]
    public Task<IActionResult> SendCommunication(
        int incidentId,
        int communicationId,
        CancellationToken cancellationToken) =>
        Write(async user => Ok(IncidentCommunicationResponse.From(await communications.SendAsync(
            incidentId, communicationId, user, cancellationToken))));

    [HttpPost("{incidentId:int}/close")]
    [RequireAction("fiber.incidents.close")]
    public Task<IActionResult> Close(
        int incidentId,
        [FromBody] CloseFiberIncidentRequest request,
        CancellationToken cancellationToken) =>
        Write(async user =>
        {
            var closed = await closure.CloseAsync(incidentId, request.ToInput(), user, cancellationToken);
            var generationId = briefGeneration.StartFiberIncident(incidentId);
            return Ok(FiberIncidentClosureResponse.From(closed, generationId));
        });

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
    [RequireAction("fiber.incidents.close")]
    public Task<IActionResult> RetryKmz(int incidentId, CancellationToken cancellationToken) =>
        Write(async user => Ok(IncidentArtifactResponse.From(await closure.RetryKmzAsync(incidentId, user, cancellationToken))));

    /// <summary>The incident's latest AI brief: <c>{content, generated_at}</c>, both null before the first one.</summary>
    [HttpGet("{incidentId:int}/brief")]
    public async Task<IActionResult> GetBrief(int incidentId, [FromServices] FiberIncidentBriefCommands briefs, CancellationToken cancellationToken) =>
        await briefs.GetAsync(incidentId, cancellationToken) is { } brief
            ? Ok(new { content = brief.Content, generated_at = brief.GeneratedAtUtc })
            : NotFound(new { detail = "Fiber incident not found." });

    /// <summary>Starts an LLM brief for one incident in the background; poll <c>brief/status</c> with the returned ID.</summary>
    [HttpPost("{incidentId:int}/brief/generate")]
    [RequireAction("reports.generate")]
    public IActionResult GenerateBrief(int incidentId, [FromServices] DashboardBriefGenerationState generation) =>
        Ok(new { status = "started", generation_id = generation.StartFiberIncident(incidentId).ToString() });

    [HttpGet("brief/status")]
    public IActionResult GetBriefStatus(
        [FromServices] DashboardBriefGenerationState generation, [FromQuery(Name = "generation_id")] string? generationId)
    {
        if (string.IsNullOrWhiteSpace(generationId))
        {
            return UnprocessableEntity(new { detail = "generation_id is required." });
        }
        return Guid.TryParse(generationId, out var id) && generation.GetProgress(id) is { } progress
            ? Ok(progress)
            : Ok(new { status = "unknown" });
    }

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
        catch (FiberIncidentFieldValidationException exception)
        {
            return UnprocessableEntity(new
            {
                detail = new
                {
                    code = "field_validation",
                    fields = exception.Fields,
                    message = exception.Message,
                },
            });
        }
        catch (IncidentCrewTypeValidationException exception)
        {
            return UnprocessableEntity(new
            {
                detail = new
                {
                    code = "field_validation",
                    fields = exception.Fields,
                    message = exception.Message,
                },
            });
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

    private IActionResult NetworkSourceUnavailable(FiberNetworkFailure failure, string? errorCode) =>
        StatusCode(StatusCodes.Status503ServiceUnavailable, new
        {
            detail = new
            {
                code = errorCode ?? failure.ToString(),
                message = "The fiber network data source is not currently available.",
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
