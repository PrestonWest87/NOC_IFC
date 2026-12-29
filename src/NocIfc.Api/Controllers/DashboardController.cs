using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Authentication;
using NocIfc.Api.Authorization;
using NocIfc.Api.Contracts;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Application.Features.AIOps;
using NocIfc.Application.Features.Dashboard;
using NocIfc.Application.Features.Reporting;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Reporting;
using NocIfc.Api.Services;

namespace NocIfc.Api.Controllers;

[ApiController]
[Route("api/v1/dashboard")]
[RequirePage("page.dashboards")]
public sealed class DashboardController(
    DashboardQueries dashboard,
    ExecutiveIntelQueries executiveIntel,
    InternalRiskQueries internalRisk,
    InternalRiskScoringCommands internalRiskScoring,
    ThreatArticleQueries articles,
    AiopsSitrepActionCommands sitrepActions,
    DashboardBriefGenerationState briefGeneration,
    InfrastructureStabilityCommands infrastructure) : ControllerBase
{
    [HttpGet("infrastructure-stability")]
    [RequireAction("tab.dashboards.infrastructure")]
    public async Task<IActionResult> GetInfrastructureStability(CancellationToken cancellationToken) =>
        Ok(new
        {
            history_days = InfrastructureStabilityCommands.HistoryDays,
            metrics = (await infrastructure.GetAsync(DateTime.UtcNow, cancellationToken)).Select(metric => new
            {
                id = metric.Id,
                current = StabilityValues(metric.Current),
                latest_at = metric.LatestUtc,
                daily = metric.Daily.Select(day => new
                {
                    day = day.Day.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
                    values = StabilityValues(day.Values),
                }),
                devices = metric.Devices,
                lowest = (metric.Lowest ?? []).Select(device => new
                {
                    node = device.Node,
                    @interface = device.Interface,
                    description = device.Description,
                    site = device.Site,
                    hours = device.Hours,
                    availability = device.Availability,
                    response_time_ms = device.ResponseTimeMs,
                    packet_loss = device.PacketLoss,
                    percent_down = device.PercentDown,
                    lowest_availability = device.LowestAvailability,
                    lowest_at = device.LowestAtUtc,
                }),
            }),
        });

    private static object StabilityValues(InfrastructureStabilityValues values) => new
    {
        availability = values.Availability,
        response_time_ms = values.ResponseTimeMs,
        packet_loss = values.PacketLoss,
        percent_down = values.PercentDown,
    };

    private static InfrastructureContextScope InfrastructureScope(AuthenticatedUser user)
    {
        var access = user.Access;
        return new InfrastructureContextScope(
            Alerts: access.Has("page.aiops-rca") && access.Has("tab.aiops-rca.board"),
            FiberIncidents: access.Has("page.fiber-incidents"),
            Weather: access.Has("page.regional-grid") && access.Has("tab.regional-grid.alerts"),
            OperationalEmails: access.Has("page.operational-email"),
            SiteTypes: user.IsAdministrator ? null : access.SiteTypes,
            // The window spans yesterday, which only shift-log history readers can see; others read only their own roles.
            ShiftLogs: access.Has("page.shift-logbook") && access.Has("tab.shift-logbook.history"),
            ShiftLogRoles: access.Has("logbook.roles.all") ? null : user.Roles.ToHashSet(StringComparer.Ordinal));
    }

    /// <summary>Starts a scoped background Infrastructure Stability Brief generation; poll the process-local status route for progress, token usage, and the final unsaved brief.</summary>
    [HttpPost("infrastructure-stability/brief")]
    [RequireAction("tab.dashboards.infrastructure")]
    [RequireAction("reports.generate")]
    public IActionResult GenerateInfrastructureBrief()
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }

        var id = briefGeneration.StartInfrastructureStability(user.Id, InfrastructureScope(user));
        return Ok(new { status = "started", generation_id = id.ToString() });
    }

    [HttpGet("infrastructure-stability/brief-status")]
    [RequireAction("tab.dashboards.infrastructure")]
    public IActionResult GetInfrastructureBriefGenerationStatus(
        [FromQuery(Name = "generation_id")] string? generationId)
    {
        if (string.IsNullOrWhiteSpace(generationId))
        {
            return UnprocessableEntity(new { detail = "generation_id is required." });
        }
        if (!Guid.TryParse(generationId, out var id))
        {
            return Ok(new { status = "unknown" });
        }

        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }

        var snapshot = briefGeneration.GetInfrastructureProgress(id, user.Id, InfrastructureScope(user));
        return snapshot is null
            ? Ok(new { status = "unknown" })
            : Ok(new
            {
                stage = snapshot.Progress.Stage,
                message = snapshot.Progress.Message,
                total_items = snapshot.Progress.TotalItems,
                processed_items = snapshot.Progress.ProcessedItems,
                percent = snapshot.Progress.Percent,
                error = snapshot.Progress.Error,
                llm_usage = snapshot.Progress.LlmUsage,
                brief = snapshot.Brief,
                generated_at = snapshot.GeneratedAtUtc,
            });
    }

    [HttpPost("infrastructure-stability/import")]
    [RequireAction("tab.dashboards.infrastructure")]
    [RequireAction("reports.infrastructure.import")]
    [RequestSizeLimit(InfrastructureStabilityWorkbook.MaxFileBytes + 64 * 1024)]
    [RequestFormLimits(MultipartBodyLengthLimit = InfrastructureStabilityWorkbook.MaxFileBytes + 64 * 1024)]
    public async Task<IActionResult> ImportInfrastructureStability([FromForm] IFormFile? file, CancellationToken cancellationToken)
    {
        if (file is null || !file.FileName.EndsWith(".xlsx", StringComparison.OrdinalIgnoreCase))
        {
            return UnprocessableEntity(new { detail = "Choose the SolarWinds stability report exported as an Excel (.xlsx) file." });
        }
        if (file.Length <= 0 || file.Length > InfrastructureStabilityWorkbook.MaxFileBytes)
        {
            return UnprocessableEntity(new { detail = $"The report file is empty or larger than {InfrastructureStabilityWorkbook.MaxFileBytes / (1024 * 1024)} MB." });
        }
        try
        {
            await using var stream = file.OpenReadStream();
            var result = await infrastructure.ImportAsync(stream, DateTime.UtcNow, cancellationToken);
            return Ok(new { samples = result.Samples, devices = result.Devices, metrics = result.Metrics });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    /// <summary>The imported Helix change calendar, highest risk first.</summary>
    [HttpGet("infrastructure-changes")]
    [RequireAction("tab.dashboards.infrastructure")]
    public async Task<IActionResult> GetInfrastructureChanges([FromServices] ChangeRequestCommands changes, CancellationToken cancellationToken)
    {
        var (items, importedAt) = await changes.GetAsync(cancellationToken);
        return Ok(new
        {
            imported_at = importedAt,
            changes = items.Select(change => new
            {
                display_id = change.DisplayId,
                summary = change.Summary,
                status = change.Status,
                risk_level = change.RiskLevel,
                start_at = change.StartUtc,
                end_at = change.EndUtc,
            }),
        });
    }

    [HttpPost("infrastructure-changes/import")]
    [RequireAction("tab.dashboards.infrastructure")]
    [RequireAction("reports.infrastructure.import")]
    [RequestSizeLimit(HelixChangeCalendarCsv.MaxFileBytes + 64 * 1024)]
    [RequestFormLimits(MultipartBodyLengthLimit = HelixChangeCalendarCsv.MaxFileBytes + 64 * 1024)]
    public async Task<IActionResult> ImportInfrastructureChanges(
        [FromServices] ChangeRequestCommands changes, [FromForm] IFormFile? file, CancellationToken cancellationToken)
    {
        if (file is null || !file.FileName.EndsWith(".csv", StringComparison.OrdinalIgnoreCase))
        {
            return UnprocessableEntity(new { detail = "Choose the Helix change calendar exported as a CSV (.csv) file." });
        }
        if (file.Length <= 0 || file.Length > HelixChangeCalendarCsv.MaxFileBytes)
        {
            return UnprocessableEntity(new { detail = "The calendar file is empty or larger than 2 MB." });
        }
        try
        {
            await using var stream = file.OpenReadStream();
            return Ok(new { changes = await changes.ImportAsync(stream, DateTime.UtcNow, cancellationToken) });
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    /// <summary>The Intrusive MOPs, newest date first.</summary>
    [HttpGet("infrastructure-mops")]
    [RequireAction("tab.dashboards.infrastructure")]
    public async Task<IActionResult> GetInfrastructureMops([FromServices] IntrusiveMopCommands mops, CancellationToken cancellationToken) =>
        Ok(new { mops = (await mops.ListAsync(null, cancellationToken)).Select(MopResponse) });

    [HttpPost("infrastructure-mops")]
    [RequireAction("tab.dashboards.infrastructure")]
    [RequireAction("reports.infrastructure.import")]
    public async Task<IActionResult> AddInfrastructureMop(
        [FromServices] IntrusiveMopCommands mops, [FromBody] InfrastructureMopRequest request, CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        try
        {
            var mop = await mops.AddAsync(request.WorkOrders, request.Summary, request.Level, request.Date, request.Description, user.Username,
                DateTime.UtcNow, cancellationToken, request.SourceEmailId);
            return StatusCode(StatusCodes.Status201Created, MopResponse(mop));
        }
        catch (ArgumentException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
        catch (InvalidOperationException exception)
        {
            return Conflict(new { detail = exception.Message });
        }
    }

    /// <summary>MOP drafts from recent sent or scheduled Fiber Maintenance Notifications that no MOP was added from yet.</summary>
    [HttpGet("infrastructure-mops/suggestions")]
    [RequireAction("tab.dashboards.infrastructure")]
    [RequireAction("reports.infrastructure.import")]
    [RequirePage("page.operational-email")]
    public async Task<IActionResult> GetInfrastructureMopSuggestions([FromServices] IntrusiveMopCommands mops, CancellationToken cancellationToken) =>
        Ok(new
        {
            suggestions = (await mops.SuggestFromFiberMaintenanceAsync(DateTime.UtcNow, cancellationToken)).Select(suggestion => new
            {
                email_id = suggestion.EmailId,
                status = suggestion.Status,
                subject = suggestion.Subject,
                sent_at = suggestion.SentUtc,
                scheduled_at = suggestion.ScheduledUtc,
                work_orders = suggestion.WorkOrders,
                summary = suggestion.Summary,
                level = suggestion.Level,
                date = suggestion.Date?.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
                description = suggestion.Description,
            }),
        });

    [HttpDelete("infrastructure-mops/{id:int}")]
    [RequireAction("tab.dashboards.infrastructure")]
    [RequireAction("reports.infrastructure.import")]
    public async Task<IActionResult> DeleteInfrastructureMop([FromServices] IntrusiveMopCommands mops, int id, CancellationToken cancellationToken) =>
        await mops.DeleteAsync(id, cancellationToken) ? NoContent() : NotFound(new { detail = "The MOP was not found." });

    private static object MopResponse(IntrusiveMop mop) => new
    {
        id = mop.Id,
        work_orders = mop.WorkOrders,
        summary = mop.Summary,
        level = mop.Level,
        date = mop.Date.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
        description = mop.Description,
        created_by = mop.CreatedBy,
        created_at = mop.CreatedAtUtc,
        source_email_id = mop.SourceEmailId,
    };

    [HttpGet("metrics")]
    [RequireAction("tab.dashboards.operational")]
    public async Task<IActionResult> GetMetrics(CancellationToken cancellationToken) =>
        Ok(DashboardMetricsResponse.From(await dashboard.GetMetricsAsync(cancellationToken)));

    /// <summary>Hourly history of the four Operational metrics (each hour's highest value), oldest first; 422 outside 1-720 hours.</summary>
    [HttpGet("metric-history")]
    [RequireAction("tab.dashboards.operational")]
    public async Task<IActionResult> GetMetricHistory([FromQuery] int hours = 168, CancellationToken cancellationToken = default)
    {
        try
        {
            return Ok((await dashboard.GetMetricHistoryAsync(hours, cancellationToken)).Select(DashboardMetricSampleResponse.From).ToArray());
        }
        catch (ArgumentOutOfRangeException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message.Split(" (Parameter")[0] });
        }
    }

    [HttpGet("pinned-articles")]
    [RequireAction("tab.dashboards.operational")]
    public async Task<IActionResult> GetPinnedArticles(CancellationToken cancellationToken) =>
        Ok((await articles.GetPinnedAsync(cancellationToken)).Select(ThreatArticleResponse.From).ToArray());

    [HttpGet("live-articles")]
    [RequireAction("tab.dashboards.operational")]
    public async Task<IActionResult> GetLiveArticles(
        [FromQuery] int limit = 15,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var result = await articles.GetLiveAsync(limit, cancellationToken);
            return Ok(result.Select(ThreatArticleResponse.From).ToArray());
        }
        catch (ArgumentOutOfRangeException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpGet("hazards")]
    [RequireAction("tab.dashboards.operational")]
    public async Task<IActionResult> GetHazards(
        [FromQuery] int limit = 15,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var result = await dashboard.GetHazardsAsync(limit, cancellationToken);
            return Ok(result.Select(DashboardRegionalHazardResponse.From).ToArray());
        }
        catch (ArgumentOutOfRangeException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpGet("threat-trends")]
    [RequireAction("tab.dashboards.global-risk")]
    public async Task<IActionResult> GetThreatTrends(
        [FromQuery] int days = 14,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var scores = await dashboard.GetThreatTrendsAsync(days, cancellationToken);
            return Ok(scores.Select(DailyThreatScoreResponse.From).ToArray());
        }
        catch (ArgumentOutOfRangeException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpGet("executive-intel")]
    [RequireAction("tab.dashboards.global-risk")]
    public async Task<IActionResult> GetExecutiveIntel(CancellationToken cancellationToken) =>
        Ok(ExecutiveIntelResponse.From(await executiveIntel.GetAsync(cancellationToken)));

    [HttpGet("internal-risk")]
    [RequireAction("tab.dashboards.internal-risk")]
    public async Task<IActionResult> GetInternalRisk(CancellationToken cancellationToken)
    {
        var result = await internalRisk.GetLatestAsync(cancellationToken);
        return result is null
            ? Ok(new { status = "empty", message = "No internal risk snapshot available yet." })
            : Ok(InternalRiskResponse.From(result));
    }

    [HttpGet("internal-risk/history")]
    [RequireAction("tab.dashboards.internal-risk")]
    public async Task<IActionResult> GetInternalRiskHistory(
        [FromQuery] int days = 28,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var result = await internalRisk.GetHistoryAsync(days, cancellationToken);
            return Ok(result.Select(InternalRiskHistoryResponse.From).ToArray());
        }
        catch (ArgumentOutOfRangeException exception)
        {
            return UnprocessableEntity(new { detail = exception.Message });
        }
    }

    [HttpPost("generate-internal-risk")]
    [RequireAction("tab.dashboards.internal-risk")]
    [RequireAction("risk.snapshot.generate")]
    public async Task<IActionResult> GenerateInternalRisk(CancellationToken cancellationToken) =>
        Ok(InternalRiskGenerationResponse.From(
            await internalRiskScoring.GenerateAndSaveAsync(cancellationToken)));

    [HttpGet("briefs")]
    public async Task<IActionResult> GetBriefs(CancellationToken cancellationToken)
    {
        var user = AuthenticatedUserContext.GetUser(HttpContext);
        if (user is null)
        {
            return Unauthorized(new { detail = new { code = "unauthenticated", message = "Not authenticated" } });
        }
        return Ok(await dashboard.GetBriefsAsync(user, cancellationToken));
    }

    [HttpPost("generate-unified-brief")]
    [RequireAction("tab.dashboards.unified-brief")]
    [RequireAction("reports.generate")]
    public IActionResult GenerateUnifiedBrief()
    {
        var id = briefGeneration.StartUnified();
        return Ok(new { status = "started", generation_id = id.ToString() });
    }

    [HttpGet("brief-generation-status")]
    [RequireAction("tab.dashboards.unified-brief")]
    public IActionResult GetUnifiedBriefGenerationStatus([FromQuery(Name = "generation_id")] string? generationId)
    {
        if (string.IsNullOrWhiteSpace(generationId))
        {
            return UnprocessableEntity(new { detail = "generation_id is required." });
        }
        if (!Guid.TryParse(generationId, out var id))
        {
            return Ok(new { status = "unknown" });
        }
        return briefGeneration.GetProgress(id) is { } progress
            ? Ok(progress)
            : Ok(new { status = "unknown" });
    }

    [HttpPost("generate-global-brief")]
    [RequireAction("tab.dashboards.global-risk")]
    [RequireAction("reports.generate")]
    public IActionResult GenerateGlobalBrief()
    {
        var id = briefGeneration.StartGlobal();
        return Ok(new { status = "started", generation_id = id.ToString() });
    }

    [HttpGet("global-brief-generation-status")]
    [RequireAction("tab.dashboards.global-risk")]
    public IActionResult GetGlobalBriefGenerationStatus([FromQuery(Name = "generation_id")] string? generationId)
    {
        if (string.IsNullOrWhiteSpace(generationId))
        {
            return UnprocessableEntity(new { detail = "generation_id is required." });
        }
        if (!Guid.TryParse(generationId, out var id))
        {
            return Ok(new { status = "unknown" });
        }
        return briefGeneration.GetProgress(id) is { } progress
            ? Ok(progress)
            : Ok(new { status = "unknown" });
    }

    [HttpPost("generate-internal-brief")]
    [RequireAction("tab.dashboards.internal-risk")]
    [RequireAction("reports.generate")]
    public IActionResult GenerateInternalBrief()
    {
        var id = briefGeneration.StartInternal();
        return Ok(new { status = "started", generation_id = id.ToString() });
    }

    [HttpGet("internal-brief-generation-status")]
    [RequireAction("tab.dashboards.internal-risk")]
    public IActionResult GetInternalBriefGenerationStatus([FromQuery(Name = "generation_id")] string? generationId)
    {
        if (string.IsNullOrWhiteSpace(generationId))
        {
            return UnprocessableEntity(new { detail = "generation_id is required." });
        }
        if (!Guid.TryParse(generationId, out var id))
        {
            return Ok(new { status = "unknown" });
        }
        return briefGeneration.GetProgress(id) is { } progress
            ? Ok(progress)
            : Ok(new { status = "unknown" });
    }

    [HttpPost("generate-rolling-summary")]
    [RequireAction("tab.dashboards.operational")]
    [RequireAction("reports.generate")]
    public async Task<IActionResult> GenerateRollingSummary(CancellationToken cancellationToken)
    {
        var result = await sitrepActions.RefreshBriefingAsync(cancellationToken);
        return result.Success
            ? Ok(new { status = "ok", summary = result.Content })
            : Ok(new { status = "error", message = result.Content });
    }

    [HttpPost("generate-scoring-rationale")]
    [RequireAction("tab.dashboards.global-risk")]
    [RequireAction("ai.functions.trigger")]
    public async Task<IActionResult> GenerateScoringRationale(
        [FromBody] RcaSitrepActionRequest? request,
        CancellationToken cancellationToken)
    {
        var result = await sitrepActions.GenerateScoringRationaleAsync(
            request?.ToIntelInput() ?? new AiopsScoringRationaleInput("UNKNOWN", [], [], []),
            cancellationToken);
        return result.Success
            ? Ok(new { status = "ok", report = result.Content })
            : Ok(new { status = "error", message = result.Content });
    }
}
