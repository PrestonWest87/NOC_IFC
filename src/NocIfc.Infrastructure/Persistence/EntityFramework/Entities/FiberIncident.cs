namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class FiberIncident
{
    public int Id { get; set; }
    public string Status { get; set; } = null!;
    public DateTime StartedAtUtc { get; set; }
    public string ALocation { get; set; } = null!;
    public string ZLocation { get; set; } = null!;
    public string StartSpliceId { get; set; } = null!;
    public string EndSpliceId { get; set; } = null!;
    public string OnSiteContactName { get; set; } = null!;
    public string? OnSiteContactPhone { get; set; }
    public string? OnSiteContactEmail { get; set; }
    public string RouteState { get; set; } = null!;
    public DateTime? RouteRetrievedAtUtc { get; set; }
    public string? RouteSourceRevision { get; set; }
    public string? ClosureReason { get; set; }
    public string? ClosureBrief { get; set; }
    public DateTime? ClosureBriefGeneratedAtUtc { get; set; }
    public string? AiBrief { get; set; }
    public DateTime? AiBriefGeneratedAtUtc { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public int? CreatedBy { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public DateTime? ClosedAtUtc { get; set; }
    public int? ClosedBy { get; set; }
}
