namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentCommunicationDetail(
    IncidentCommunication Communication,
    IReadOnlyList<IncidentCommunicationDelivery> Deliveries);
