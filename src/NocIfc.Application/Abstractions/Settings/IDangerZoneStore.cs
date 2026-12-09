using NocIfc.Domain.Identity;

namespace NocIfc.Application.Abstractions.Settings;

public interface IDangerZoneStore
{
    Task DeleteRecordAsync(string tableName, int recordId, CancellationToken cancellationToken);
    /// <summary>Clears allowlisted tables. Clearing sites returns Resource Management references to the home base, audited under <paramref name="actor"/>.</summary>
    Task ClearTablesAsync(IReadOnlyList<string> tableNames, AuthenticatedUser actor, CancellationToken cancellationToken);
    Task ClearCrimeDataAsync(CancellationToken cancellationToken);
    Task ClearWeatherDataAsync(CancellationToken cancellationToken);
    Task ClearTimelineEventsAsync(CancellationToken cancellationToken);
    Task ClearActiveAlertsAsync(CancellationToken cancellationToken);
    Task RunDatabaseMaintenanceAsync(DateTime nowUtc, CancellationToken cancellationToken);
    /// <summary>The most recent retention cleanup run, or null if none has finished since the data directory was created.</summary>
    DatabaseMaintenanceRun? GetLastDatabaseMaintenanceRun();
}

/// <summary>Outcome of one retention cleanup. <paramref name="Status"/> is completed, failed, or cancelled.</summary>
public sealed record DatabaseMaintenanceRun(
    DateTimeOffset StartedAt,
    DateTimeOffset FinishedAt,
    string Status,
    string? Error,
    long DatabaseBytesBefore,
    long DatabaseBytesAfter,
    IReadOnlyDictionary<string, long> RowsDeleted);
