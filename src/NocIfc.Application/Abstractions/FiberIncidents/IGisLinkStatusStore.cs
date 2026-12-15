namespace NocIfc.Application.Abstractions.FiberIncidents;

public interface IGisLinkStatusStore
{
    IReadOnlyList<FiberNetworkLinkStatus> GetStatuses(IEnumerable<string> linkIds);
    void SetStatus(FiberNetworkLinkStatus status);
    void Reset(string linkId);
}
