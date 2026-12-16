namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentCrewIdentity
{
    public int Id { get; set; }
    public string CrewType { get; set; } = null!;
    public string? CompanyName { get; set; }
    public string CrewName { get; set; } = null!;
    public string? LeadName { get; set; }
    public string? Email { get; set; }
    public string? Phone { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public int? CreatedBy { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
}
