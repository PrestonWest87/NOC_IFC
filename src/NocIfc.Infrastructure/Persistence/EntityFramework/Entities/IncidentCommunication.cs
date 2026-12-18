namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentCommunication
{
    public int Id { get; set; }
    public int IncidentId { get; set; }
    public int CreatedBy { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public string Subject { get; set; } = null!;
    public string Body { get; set; } = null!;
    public string RecipientSnapshotJson { get; set; } = null!;
    public string State { get; set; } = null!;
}
