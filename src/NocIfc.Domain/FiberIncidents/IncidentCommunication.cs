namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentCommunication(
    int Id,
    int IncidentId,
    int CreatedBy,
    DateTime CreatedAtUtc,
    DateTime UpdatedAtUtc,
    string Subject,
    string Body,
    string RecipientSnapshotJson,
    string State);
