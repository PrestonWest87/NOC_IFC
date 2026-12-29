using System.Globalization;
using System.Text.RegularExpressions;
using NocIfc.Application.Features.FiberIncidents;
using NocIfc.Domain.FiberIncidents;

namespace NocIfc.Api.Contracts;

public sealed class InitialIncidentCrewGroupRequest
{
    public int? CrewTypeId { get; init; }
    public int? CrewCount { get; init; }
    public IReadOnlyList<string?>? LeadNames { get; init; }
    public string? LeadName { get; init; }
    public string? Phone { get; init; }
    public string? Email { get; init; }

    public InitialIncidentCrewGroupInput ToInput() => new(CrewTypeId, CrewCount, LeadNames, LeadName, Phone, Email);
}

public sealed class CreateFiberIncidentRequest
{
    public string? StartedAt { get; init; }
    public string? ALocation { get; init; }
    public string? ZLocation { get; init; }
    public string? StartSpliceId { get; init; }
    public string? EndSpliceId { get; init; }
    public string? OnSiteContactName { get; init; }
    public string? OnSiteContactPhone { get; init; }
    public string? OnSiteContactEmail { get; init; }
    public IReadOnlyList<int>? CircuitIds { get; init; }
    public IReadOnlyList<InitialIncidentCrewGroupRequest>? InitialCrewGroups { get; init; }

    public CreateFiberIncidentInput ToInput() => new(
        FiberIncidentTimestamp.Parse(StartedAt),
        ALocation,
        ZLocation,
        StartSpliceId,
        EndSpliceId,
        OnSiteContactName,
        OnSiteContactPhone,
        OnSiteContactEmail,
        CircuitIds,
        InitialCrewGroups?.Select(group => group.ToInput()).ToArray());
}

public sealed class IncidentCompanyRequest
{
    public string? Name { get; init; }

    public IncidentCompanyInput ToInput() => new(Name);
}

public sealed class IncidentCrewTypeRequest
{
    public string? Name { get; init; }

    public IncidentCrewTypeInput ToInput() => new(Name);
}

public sealed class CreateIncidentCrewGroupRequest
{
    public int? CrewTypeId { get; init; }
    public int? CrewCount { get; init; }
    public IReadOnlyList<string?>? LeadNames { get; init; }
    public string? LeadName { get; init; }
    public string? Phone { get; init; }
    public string? Email { get; init; }

    public IncidentCrewGroupInput ToInput() => new(CrewTypeId, CrewCount, LeadNames, LeadName, Phone, Email);
}

public sealed class UpdateIncidentCrewGroupRequest
{
    public int? CrewCount { get; init; }
    public IReadOnlyList<string?>? LeadNames { get; init; }
    public string? LeadName { get; init; }
    public string? Phone { get; init; }
    public string? Email { get; init; }

    public UpdateIncidentCrewGroupInput ToInput() => new(CrewCount, LeadNames, LeadName, Phone, Email);
}

public sealed class CrewGroupMilestoneRequest
{
    public string? Milestone { get; init; }
}

public sealed class AdditionalIncidentRouteRequest
{
    public string? StartSpliceId { get; init; }
    public string? EndSpliceId { get; init; }
}

public sealed class AddIncidentCircuitsRequest
{
    public IReadOnlyList<int>? CircuitIds { get; init; }
}

public sealed class RestoreIncidentRangeRequest
{
    public int? RouteSnapshotId { get; init; }
    public string? StartSpliceId { get; init; }
    public string? EndSpliceId { get; init; }
}

public sealed class IncidentNoteRequest
{
    public string? Body { get; init; }
}

public sealed class CloseFiberIncidentRequest
{
    public bool? ConfirmUnrestored { get; init; }
    public string? ClosureReason { get; init; }

    public CloseFiberIncidentInput ToInput() => new(ConfirmUnrestored ?? false, ClosureReason);
}

public sealed class IncidentCommunicationRecipientGroupRequest
{
    public string? Company { get; init; }
    public IReadOnlyList<string>? Recipients { get; init; }

    public IncidentCommunicationRecipientGroupInput ToInput() => new(Company, Recipients);
}

public sealed class IncidentCommunicationUpdateRequest
{
    public string? Subject { get; init; }
    public string? Body { get; init; }
    public IReadOnlyList<IncidentCommunicationRecipientGroupRequest>? Groups { get; init; }

    public IncidentCommunicationUpdateInput ToInput() => new(Subject, Body, Groups?.Select(group => group.ToInput()).ToArray());
}

public sealed record IncidentCommunicationResponse(
    IncidentCommunication Communication,
    IReadOnlyList<IncidentCommunicationDelivery> Deliveries,
    IReadOnlyList<IncidentCommunicationPreview> Previews)
{
    public static IncidentCommunicationResponse From(IncidentCommunicationView view) =>
        new(view.Communication, view.Deliveries, view.Previews);
}

internal static class FiberIncidentTimestamp
{
    private static readonly Regex ExplicitOffset = new(@"(?:Z|[+-][0-9]{2}:[0-9]{2})$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static DateTimeOffset? Parse(string? value)
    {
        if (value is null) return null;
        if (!ExplicitOffset.IsMatch(value)
            || !DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.None, out var timestamp))
        {
            throw new ArgumentException("Timestamp must be ISO-8601 with an explicit timezone offset.");
        }
        return timestamp;
    }
}

public sealed record FiberIncidentDetailResponse(
    FiberIncident Incident,
    IReadOnlyList<IncidentRouteSnapshot> RouteSnapshots,
    IReadOnlyList<IncidentSection> Sections,
    IReadOnlyList<IncidentRouteSpan> RouteSpans,
    IReadOnlyList<IncidentRoutePoint> RoutePoints,
    IReadOnlyList<IncidentCircuitSnapshot> Circuits,
    IReadOnlyList<IncidentCrewGroup> CrewGroups,
    IReadOnlyList<IncidentTimelineEntry> Timeline,
    IncidentArtifactResponse? Artifact = null)
{
    public static FiberIncidentDetailResponse From(FiberIncidentDetail detail, IncidentArtifact? artifact = null) => new(
        detail.Incident,
        detail.Routes,
        detail.Sections,
        detail.RouteSpans,
        detail.RoutePoints,
        detail.Circuits,
        detail.CrewGroups,
        detail.Timeline,
        artifact is null ? null : IncidentArtifactResponse.From(artifact));
}

public sealed record IncidentArtifactResponse(
    int Id,
    int IncidentId,
    string Type,
    string Status,
    string MediaType,
    string FileName,
    long? ByteCount,
    string? Sha256,
    DateTime? GeneratedAtUtc,
    string? SourceRevision)
{
    public static IncidentArtifactResponse From(IncidentArtifact artifact) => new(
        artifact.Id,
        artifact.IncidentId,
        artifact.Type,
        artifact.Status,
        artifact.MediaType,
        artifact.FileName,
        artifact.ByteCount,
        artifact.Sha256,
        artifact.GeneratedAtUtc,
        artifact.SourceRevision);
}

public sealed record FiberIncidentClosureResponse(
    FiberIncidentDetailResponse Incident,
    IncidentArtifactResponse Artifact,
    Guid BriefGenerationId)
{
    public static FiberIncidentClosureResponse From(FiberIncidentClosureView closure, Guid briefGenerationId) => new(
        FiberIncidentDetailResponse.From(closure.Incident, closure.Artifact),
        IncidentArtifactResponse.From(closure.Artifact),
        briefGenerationId);
}

public sealed record FiberIncidentBoardResponse(
    FiberIncidentBoardTotals Totals,
    IReadOnlyList<FiberIncidentBoardIncident> Incidents,
    IReadOnlyList<FiberIncidentSpanOverlay> SpanOverlays,
    IReadOnlyList<NocIfc.Application.Abstractions.FiberIncidents.FiberNetworkLinkStatus> GisLinks)
{
    public static FiberIncidentBoardResponse From(FiberIncidentBoardView board) => new(
        board.Totals,
        board.Incidents,
        board.SpanOverlays,
        board.GisLinks);
}
