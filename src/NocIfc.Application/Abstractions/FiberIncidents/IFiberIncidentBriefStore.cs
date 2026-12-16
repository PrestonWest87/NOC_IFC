using NocIfc.Domain.FiberIncidents;

namespace NocIfc.Application.Abstractions.FiberIncidents;

/// <summary>The saved AI brief of one fiber incident.</summary>
public interface IFiberIncidentBriefStore
{
    /// <summary>Null when the incident does not exist.</summary>
    Task<FiberIncidentBrief?> GetBriefAsync(int incidentId, CancellationToken cancellationToken);

    /// <summary>Replaces the incident's brief; throws <see cref="KeyNotFoundException"/> when the incident does not exist.</summary>
    Task SaveBriefAsync(int incidentId, string content, DateTime generatedAtUtc, CancellationToken cancellationToken);
}
