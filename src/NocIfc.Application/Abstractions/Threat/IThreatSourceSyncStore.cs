using NocIfc.Domain.Threat;

namespace NocIfc.Application.Abstractions.Threat;

public interface IThreatSourceSyncStore
{
    Task<ThreatSourceSyncState?> GetAsync(string sourceKey, CancellationToken cancellationToken);
    Task<IReadOnlyList<ThreatSourceSyncState>> GetAllAsync(CancellationToken cancellationToken);
    Task UpsertAsync(ThreatSourceSyncState state, CancellationToken cancellationToken);
}
