using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

public sealed class ThreatSourceFreshnessQueries
{
    public string Classify(
        ThreatSourceSyncState? source,
        bool isEnabled,
        TimeSpan? jobInterval,
        DateTime nowUtc)
    {
        if (!isEnabled)
        {
            return ThreatSourceFreshnessStatuses.Disabled;
        }
        if (source is null)
        {
            return ThreatSourceFreshnessStatuses.Unknown;
        }
        if (source.LastSuccessAt is null)
        {
            return source.LastFailureKind is null
                ? ThreatSourceFreshnessStatuses.Unknown
                : ThreatSourceFreshnessStatuses.Error;
        }
        if (jobInterval is null || jobInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(jobInterval), "An enabled source requires a positive job interval.");
        }

        var staleAfter = TimeSpan.FromTicks(checked(jobInterval.Value.Ticks * 2));
        if (nowUtc - source.LastSuccessAt.Value > staleAfter)
        {
            return ThreatSourceFreshnessStatuses.Stale;
        }
        if (source.LastFailureKind is not null || source.LastAttemptAt > source.LastSuccessAt.Value)
        {
            return ThreatSourceFreshnessStatuses.Degraded;
        }
        return source.ItemsSeen == 0
            ? ThreatSourceFreshnessStatuses.Empty
            : ThreatSourceFreshnessStatuses.Current;
    }
}
