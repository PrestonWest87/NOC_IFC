namespace NocIfc.Infrastructure.Persistence.EntityFramework.Entities;

public sealed class IncidentCommunicationDelivery
{
    public int Id { get; set; }
    public int CommunicationId { get; set; }
    public string? Company { get; set; }
    public string RecipientSnapshotJson { get; set; } = null!;
    public int? OperationalEmailId { get; set; }
    public int? DeliveryId { get; set; }
    public string Status { get; set; } = null!;
    public DateTime? SentAtUtc { get; set; }
    public string? FailureDetail { get; set; }
}
