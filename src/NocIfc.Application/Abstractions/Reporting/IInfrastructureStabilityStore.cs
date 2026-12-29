using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Abstractions.Reporting;

public interface IInfrastructureStabilityStore
{
    /// <summary>
    /// Inserts the per-device samples in one transaction: a sample for an existing device and hour replaces it, and an older
    /// metric-level row for the same metric and hour is removed. Samples before <paramref name="deleteBeforeUtc"/> and devices
    /// left without samples are deleted.
    /// </summary>
    Task UpsertAsync(IReadOnlyList<InfrastructureStabilitySample> samples, DateTime deleteBeforeUtc, CancellationToken cancellationToken);

    /// <summary>One sample per metric and hour since <paramref name="sinceUtc"/>, averaged over the devices that reported it.</summary>
    Task<IReadOnlyList<InfrastructureStabilitySample>> GetHourlyAveragesSinceAsync(DateTime sinceUtc, CancellationToken cancellationToken);

    /// <summary>Every device of <paramref name="metric"/> with samples after <paramref name="fromUtc"/> through <paramref name="toUtc"/>, lowest availability first.</summary>
    Task<IReadOnlyList<InfrastructureStabilityDeviceSummary>> GetDevicesAsync(string metric, DateTime fromUtc, DateTime toUtc, CancellationToken cancellationToken);
}
