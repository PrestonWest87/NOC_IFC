using System.Globalization;
using System.Text;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.FiberIncidents;

public sealed record CloseFiberIncidentInput(bool ConfirmUnrestored, string? ClosureReason);

public sealed record FiberIncidentClosureView(FiberIncidentDetail Incident, IncidentArtifact Artifact);

public sealed class FiberIncidentClosureCommands(
    IFiberIncidentStore incidents,
    IFiberIncidentArtifactWriter artifacts,
    IFiberNetworkProvider network)
{
    private const int MaximumBriefLength = 20_000;

    public async Task<FiberIncidentClosureView> CloseAsync(
        int incidentId,
        CloseFiberIncidentInput input,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        var incident = await ActiveIncidentAsync(incidentId, cancellationToken);
        var unresolved = incident.Sections.Any(section => section.RestorationState != "RESTORED");
        if (unresolved && !input.ConfirmUnrestored)
        {
            throw new InvalidOperationException("Confirm closure while affected fiber sections remain unrestored.");
        }
        var reason = NormalizeReason(input.ClosureReason);
        if (unresolved && reason is null)
        {
            throw new ArgumentException("A closure reason is required while fiber sections remain unrestored.");
        }

        var closedAt = DateTime.UtcNow;
        var brief = BuildBrief(incident, reason, closedAt);
        var artifact = artifacts.BuildKmz(incident);
        var saved = await incidents.CloseIncidentAsync(
            incidentId,
            incident.Incident.UpdatedAtUtc,
            input.ConfirmUnrestored,
            reason,
            brief,
            closedAt,
            artifact,
            actor,
            cancellationToken);
        var savedArtifact = await incidents.GetArtifactAsync(incidentId, cancellationToken)
            ?? throw new InvalidOperationException("The closure artifact state could not be reloaded.");
        return new FiberIncidentClosureView(saved, savedArtifact);
    }

    public async Task<IReadOnlyList<FiberIncident>> GetHistoryAsync(int? beforeId, int limit, CancellationToken cancellationToken)
    {
        if (limit is < 1 or > 250) throw new ArgumentException("limit must be between 1 and 250.");
        if (beforeId is <= 0) throw new ArgumentException("beforeId must be a positive integer.");
        return await incidents.GetHistoryAsync(beforeId, limit, cancellationToken);
    }

    public async Task<IncidentArtifact?> GetArtifactAsync(int incidentId, CancellationToken cancellationToken)
    {
        if (incidentId <= 0) throw new ArgumentException("incidentId must be a positive integer.");
        _ = await incidents.GetAsync(incidentId, cancellationToken)
            ?? throw new KeyNotFoundException("Fiber incident not found.");
        return await incidents.GetArtifactAsync(incidentId, cancellationToken);
    }

    public async Task<IncidentArtifact> RetryKmzAsync(
        int incidentId,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        var incident = await incidents.GetAsync(incidentId, cancellationToken)
            ?? throw new KeyNotFoundException("Fiber incident not found.");
        if (incident.Incident.Status != "CLOSED") throw new InvalidOperationException("Only closed incidents can retry KMZ generation.");
        var previous = await incidents.GetArtifactAsync(incidentId, cancellationToken)
            ?? throw new KeyNotFoundException("KMZ artifact not found.");
        if (previous.Status is not ("UNAVAILABLE" or "FAILED"))
        {
            throw new InvalidOperationException("Only unavailable or failed KMZ artifacts can be retried.");
        }

        FiberIncidentDetail source = incident;
        if (incident.Sections.Count == 0 && incident.RoutePoints.Count == 0)
        {
            var trace = await network.TraceRouteAsync(
                new FiberRouteQuery(incident.Incident.StartSpliceId, incident.Incident.EndSpliceId), cancellationToken);
            if (trace.Failure == FiberNetworkFailure.None && trace.Value is null)
            {
                throw new InvalidOperationException("The network provider returned a success status without a route.");
            }
            if (!trace.Succeeded)
            {
                await incidents.RecordArtifactRetryUnavailableAsync(incidentId, actor, CancellationToken.None);
                throw new FiberIncidentUnavailableException(trace.ErrorCode ?? trace.Failure.ToString());
            }
            FiberIncidentCommands.ValidateRoute(trace.Value!, incident.Incident.StartSpliceId, incident.Incident.EndSpliceId);
            source = WithTransientRoute(incident, trace.Value!);
        }

        var generated = artifacts.BuildKmz(source);
        return await incidents.SaveArtifactRetryAsync(incidentId, generated, actor, cancellationToken);
    }

    private async Task<FiberIncidentDetail> ActiveIncidentAsync(int incidentId, CancellationToken cancellationToken)
    {
        if (incidentId <= 0) throw new ArgumentException("incidentId must be a positive integer.");
        var detail = await incidents.GetAsync(incidentId, cancellationToken)
            ?? throw new KeyNotFoundException("Fiber incident not found.");
        if (detail.Incident.Status != "ACTIVE") throw new InvalidOperationException("Only active incidents can be closed.");
        return detail;
    }

    private static string? NormalizeReason(string? reason)
    {
        if (reason is null) return null;
        var value = reason.Trim();
        if (value.Length > 2_000) throw new ArgumentException("closureReason must be no longer than 2,000 characters.");
        if (value.Any(character => char.IsControl(character) && character is not ('\r' or '\n' or '\t')))
        {
            throw new ArgumentException("closureReason cannot contain unsupported control characters.");
        }
        return value.Length == 0 ? null : value;
    }

    private static string BuildBrief(FiberIncidentDetail incident, string? reason, DateTime closedAtUtc)
    {
        var lines = new List<string>
        {
            $"Fiber incident {incident.Incident.Id} close-out",
            $"Started: {incident.Incident.StartedAtUtc.ToString("O", CultureInfo.InvariantCulture)}",
            $"Closed: {closedAtUtc.ToString("O", CultureInfo.InvariantCulture)}",
            $"A/Z: {incident.Incident.ALocation} → {incident.Incident.ZLocation}",
            $"Splice points: {incident.Incident.StartSpliceId} → {incident.Incident.EndSpliceId}",
            $"Affected sections: {incident.Sections.Count}; restored: {incident.Sections.Count(section => section.RestorationState == "RESTORED")}; unresolved: {incident.Sections.Count(section => section.RestorationState != "RESTORED")}",
        };
        if (reason is not null) lines.Add($"Closure reason: {reason}");
        if (incident.Circuits.Count > 0)
        {
            lines.Add("Circuits:");
            lines.AddRange(incident.Circuits.Select(circuit =>
                $"- {circuit.CircuitNetworkOrderId} · {circuit.Company} · {circuit.ALocation} → {circuit.ZLocation}"));
        }
        if (incident.Timeline.Count > 0)
        {
            lines.Add("Timeline:");
            lines.AddRange(incident.Timeline.Select(entry =>
                $"- {entry.EventAtUtc.ToString("O", CultureInfo.InvariantCulture)} {entry.EventType}: {entry.Body}"));
        }

        var brief = new StringBuilder();
        foreach (var line in lines)
        {
            var extra = (brief.Length == 0 ? 0 : Environment.NewLine.Length) + line.Length;
            if (brief.Length + extra > MaximumBriefLength)
            {
                const string omitted = "\n[Additional timeline detail remains available in Incident History.]";
                brief.Append(omitted.AsSpan(0, Math.Min(omitted.Length, MaximumBriefLength - brief.Length)));
                break;
            }
            if (brief.Length > 0) brief.AppendLine();
            brief.Append(line);
        }
        return brief.ToString();
    }

    private static FiberIncidentDetail WithTransientRoute(FiberIncidentDetail incident, FiberNetworkRoute route)
    {
        const int transientId = -1;
        var routeSnapshot = new IncidentRouteSnapshot(
            0,
            incident.Incident.Id,
            "INITIAL",
            route.StartSpliceId,
            route.EndSpliceId,
            "READY",
            route.RetrievedAtUtc,
            route.SourceRevision,
            route.SourceLinkId,
            route.SourceLinkName,
            route.TotalMeasuredLengthM);
        var sections = route.Spans.Select((span, index) => new IncidentSection(
            transientId - index,
            incident.Incident.Id,
            span.Id,
            span.Name,
            span.FromNodeId,
            span.ToNodeId,
            span.GeometryGeoJson,
            span.MeasuredLengthM is > 0 ? span.MeasuredLengthM : null,
            "DAMAGED",
            null,
            null,
            route.SourceRevision,
            span.SpanNumber,
            span.Section)).ToArray();
        var points = route.Points.Select((point, index) => new IncidentRoutePoint(
            transientId - index,
            0,
            incident.Incident.Id,
            point.Id,
            point.Kind,
            point.Name,
            point.OnSpanId,
            point.Sequence,
            point.GeometryGeoJson,
            route.SourceRevision)).ToArray();
        var routeSpans = route.Spans.Select((span, index) => new IncidentRouteSpan(0, sections[index].Id, span.Sequence)).ToArray();
        return incident with
        {
            Routes = incident.Routes.Append(routeSnapshot).ToArray(),
            Sections = sections,
            RouteSpans = routeSpans,
            RoutePoints = points,
        };
    }
}
