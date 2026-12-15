using NocIfc.Application.Abstractions.FiberIncidents;

namespace NocIfc.Infrastructure.Integrations.FiberIncidents;

// shortcut: GIS authentication and trace contracts remain unconfirmed; replace this fail-closed provider before enabling outbound GIS requests.
public sealed class UnverifiedFiberNetworkProvider : IFiberNetworkProvider
{
    private const string ErrorCode = "gis_auth_not_confirmed";

    public Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteAsync(
        FiberRouteQuery query,
        CancellationToken cancellationToken) =>
        Task.FromResult(FiberNetworkResult<FiberNetworkRoute>.Failed(FiberNetworkFailure.Unavailable, ErrorCode));

    public Task<FiberNetworkResult<FiberNetworkLayer>> GetLayerAsync(
        FiberNetworkBounds bounds,
        CancellationToken cancellationToken) =>
        Task.FromResult(FiberNetworkResult<FiberNetworkLayer>.Failed(FiberNetworkFailure.Unavailable, ErrorCode));

    public IReadOnlyList<FiberNetworkLinkStatus> GetLinkStatuses() => [];
}
