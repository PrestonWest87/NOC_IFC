namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentTimelineEntry
{
    public int Id { get; set; }
    public int IncidentId { get; set; }
    public string EventType { get; set; } = null!;
    public string? Body { get; set; }
    public DateTime EventAtUtc { get; set; }
    public DateTime RecordedAtUtc { get; set; }
    public int? ActorUserId { get; set; }
    public string? ActorDisplayName { get; set; }
    public int? CrewAssignmentId { get; set; }
    public int? SectionId { get; set; }
    public int? CommunicationId { get; set; }
    public int? RouteSnapshotId { get; set; }
    public string? RangeStartSpliceId { get; set; }
    public string? RangeEndSpliceId { get; set; }
}
