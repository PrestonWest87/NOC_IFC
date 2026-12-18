namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class FiberIncidentCrewType
{
    public int Id { get; set; }
    public int CompanyId { get; set; }
    public string Name { get; set; } = null!;
    public string? LeadName { get; set; }
    public string? Phone { get; set; }
    public string? Email { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public int? CreatedBy { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public int? UpdatedBy { get; set; }
}
