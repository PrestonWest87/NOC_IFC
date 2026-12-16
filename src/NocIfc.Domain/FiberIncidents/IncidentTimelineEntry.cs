namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentTimelineEntry(
    int Id,
    int IncidentId,
    string EventType,
    string? Body,
    DateTime EventAtUtc,
    DateTime RecordedAtUtc,
    int? ActorUserId,
    string? ActorDisplayName,
    int? CrewAssignmentId,
    int? SectionId,
    int? CommunicationId,
    int? RouteSnapshotId,
    string? RangeStartSpliceId,
    string? RangeEndSpliceId);
