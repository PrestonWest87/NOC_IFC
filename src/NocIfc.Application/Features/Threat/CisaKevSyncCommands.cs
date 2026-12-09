using NocIfc.Application.Abstractions.Threat;

namespace NocIfc.Application.Features.Threat;

public sealed record CisaKevSyncResult(int AddedCount);

public sealed class CisaKevSyncCommands(ICisaKevCatalogProvider catalog, ICisaKevStore kev)
{
    /// <summary>KEVs are kept this long; the retention job deletes older rows by <c>date_added</c>.</summary>
    public const int RetentionDays = 7;

    public async Task<CisaKevSyncResult> ExecuteAsync(CancellationToken cancellationToken)
    {
        var entries = await catalog.FetchAsync(cancellationToken);
        // The catalog holds every KEV since 2021; inserting entries the retention job would delete within the hour only churns.
        var cutoff = DateTime.UtcNow.AddDays(-RetentionDays);
        var recent = entries.Where(entry => entry.DateAdded is null || entry.DateAdded >= cutoff).ToArray();
        var added = await kev.InsertMissingAsync(recent, cancellationToken);
        return new CisaKevSyncResult(added);
    }
}
