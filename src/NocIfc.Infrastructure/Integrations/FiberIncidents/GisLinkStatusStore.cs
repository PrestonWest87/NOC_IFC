using System.Collections.Concurrent;
using NocIfc.Application.Abstractions.FiberIncidents;

namespace NocIfc.Infrastructure.Integrations.FiberIncidents;

public sealed class GisLinkStatusStore : IGisLinkStatusStore
{
    private readonly ConcurrentDictionary<string, FiberNetworkLinkStatus> statuses = new(StringComparer.Ordinal);

    public IReadOnlyList<FiberNetworkLinkStatus> GetStatuses(IEnumerable<string> linkIds) =>
        linkIds.Distinct(StringComparer.Ordinal)
            .Select(linkId => statuses.TryGetValue(linkId, out var status)
                ? status
                : new FiberNetworkLinkStatus(linkId, GisLinkStatus.NotVerified, null, null, null, null))
            .ToArray();

    public void SetStatus(FiberNetworkLinkStatus status)
    {
        if (string.IsNullOrWhiteSpace(status.LinkId))
        {
            throw new ArgumentException("A GIS link id is required.", nameof(status));
        }
        statuses[status.LinkId] = status;
    }

    public void Reset(string linkId)
    {
        if (!string.IsNullOrWhiteSpace(linkId))
        {
            statuses.TryRemove(linkId, out _);
        }
    }
}
