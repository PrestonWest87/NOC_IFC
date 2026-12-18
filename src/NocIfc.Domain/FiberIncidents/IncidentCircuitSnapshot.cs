namespace NocIfc.Domain.FiberIncidents;

public sealed record IncidentCircuitSnapshot(
    int Id,
    int IncidentId,
    int? SourceDirectoryId,
    string CircuitNetworkOrderId,
    string Company,
    string ALocation,
    string ZLocation,
    int DisplayOrder);
