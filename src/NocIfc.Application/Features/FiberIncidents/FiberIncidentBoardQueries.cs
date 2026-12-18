using NocIfc.Application.Abstractions.FiberIncidents;

namespace NocIfc.Application.Features.FiberIncidents;

public sealed class FiberIncidentBoardQueries(
    IFiberIncidentStore incidents,
    IFiberNetworkProvider network)
{
    public async Task<FiberIncidentBoardView> GetAsync(CancellationToken cancellationToken)
    {
        var active = await incidents.GetActiveBoardAsync(cancellationToken);
        return FiberIncidentBoardMetrics.Build(active, DateTime.UtcNow, network.GetLinkStatuses());
    }
}
