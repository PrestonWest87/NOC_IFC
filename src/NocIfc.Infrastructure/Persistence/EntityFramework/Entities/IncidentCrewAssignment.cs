namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentCrewAssignment
{
    public int Id { get; set; }
    public int IncidentId { get; set; }
    public int CrewIdentityId { get; set; }
    public string CrewType { get; set; } = null!;
    public string? CompanyName { get; set; }
    public string CrewName { get; set; } = null!;
    public string? LeadName { get; set; }
    public string? Email { get; set; }
    public string? Phone { get; set; }
    public DateTime? DispatchedAtUtc { get; set; }
    public DateTime? OnSiteAtUtc { get; set; }
    public DateTime? WorkStartedAtUtc { get; set; }
    public DateTime? WorkCompletedAtUtc { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public int? CreatedBy { get; set; }
}
