using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Abstractions.Reporting;

public interface IInfrastructureStabilityStore
{
    /// <summary>Inserts the samples in one transaction; a sample for an existing metric and hour replaces it.</summary>
    Task UpsertAsync(IReadOnlyList<InfrastructureStabilitySample> samples, CancellationToken cancellationToken);

    Task<IReadOnlyList<InfrastructureStabilitySample>> GetSinceAsync(DateTime sinceUtc, CancellationToken cancellationToken);
}
