namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentCommunicationDelivery(
    int Id,
    int CommunicationId,
    string? Company,
    string RecipientSnapshotJson,
    int? OperationalEmailId,
    int? DeliveryId,
    string Status,
    DateTime? SentAtUtc,
    string? FailureDetail);
