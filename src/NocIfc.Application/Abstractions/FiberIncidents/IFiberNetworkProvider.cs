namespace NocIfc.Application.Abstractions.FiberIncidents;

public interface IFiberNetworkProvider
{
    Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteAsync(
        FiberRouteQuery query,
        CancellationToken cancellationToken);

    Task<FiberNetworkResult<FiberNetworkLayer>> GetLayerAsync(
        FiberNetworkBounds bounds,
        CancellationToken cancellationToken);

    IReadOnlyList<FiberNetworkLinkStatus> GetLinkStatuses();
}
