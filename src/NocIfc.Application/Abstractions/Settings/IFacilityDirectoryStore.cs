using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Settings;

namespace NocIfc.Application.Abstractions.Settings;

public interface IFacilityDirectoryStore
{
    Task<IReadOnlyList<MonitoredLocationEntry>> GetLocationsAsync(CancellationToken cancellationToken);
    Task<IReadOnlyList<MonitoredLocationEntry>> GetAdminLocationsAsync(CancellationToken cancellationToken);
    Task<IReadOnlyList<MonitoredLocationContactEntry>?> GetSiteContactsAsync(
        int locationId,
        CancellationToken cancellationToken);
    Task<IReadOnlyList<MonitoredLocationContactEntry>?> ReplaceSiteContactsAsync(
        int locationId,
        IReadOnlyList<MonitoredLocationContactValue> contacts,
        CancellationToken cancellationToken);
    Task<int> ImportLocationsAsync(
        IReadOnlyList<MonitoredLocationImportRow> locations,
        string mode,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);
    /// <summary>Updates rows with an id, inserts rows without one, and removes <paramref name="removeIds"/>, in one transaction.</summary>
    Task UpdateLocationsAsync(
        IReadOnlyList<MonitoredLocationEditRow> locations,
        IReadOnlyCollection<int> removeIds,
        AuthenticatedUser actor,
        CancellationToken cancellationToken);
}
