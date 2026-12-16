using NocIfc.Application.Abstractions.FiberIncidents;

namespace NocIfc.Infrastructure.Integrations.FiberIncidents;

// Fail closed until SQL table geometry and topology mappings have been verified; the settings metadata client does not serve runtime ICM data.
public sealed class UnverifiedFiberNetworkProvider : IFiberNetworkProvider
{
    private const string ErrorCode = "fiber_database_schema_not_verified";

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
