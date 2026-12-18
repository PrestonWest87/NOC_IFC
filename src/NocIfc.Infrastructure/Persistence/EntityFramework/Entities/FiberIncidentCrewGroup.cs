namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class FiberIncidentCrewGroup
{
    public int Id { get; set; }
    public int IncidentId { get; set; }
    public int CrewTypeId { get; set; }
    public string CompanyNameSnapshot { get; set; } = null!;
    public string CrewTypeNameSnapshot { get; set; } = null!;
    public int CrewCount { get; set; }
    public string LeadNamesJson { get; set; } = "[]";
    public string? LeadName { get; set; }
    public string? Phone { get; set; }
    public string? Email { get; set; }
    public DateTime? DispatchedAtUtc { get; set; }
    public DateTime? OnSiteAtUtc { get; set; }
    public DateTime? WorkStartedAtUtc { get; set; }
    public DateTime? WorkCompletedAtUtc { get; set; }
    public DateTime? ReleasedAtUtc { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public int? CreatedBy { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public int? UpdatedBy { get; set; }
}
