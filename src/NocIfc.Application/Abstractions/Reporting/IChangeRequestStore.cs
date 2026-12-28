using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Abstractions.Reporting;

/// <summary>The current Helix change calendar; each import replaces it.</summary>
public interface IChangeRequestStore
{
    Task ReplaceAsync(IReadOnlyList<ChangeRequest> changes, DateTime importedAtUtc, CancellationToken cancellationToken);

    /// <summary>The stored changes and when they were imported (null when nothing has been imported).</summary>
    Task<(IReadOnlyList<ChangeRequest> Changes, DateTime? ImportedAtUtc)> GetAsync(CancellationToken cancellationToken);
}
