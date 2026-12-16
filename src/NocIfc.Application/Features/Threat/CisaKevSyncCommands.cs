using System.Diagnostics;
using System.Net.Http;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

public sealed record CisaKevSyncResult(int AddedCount);

public sealed class CisaKevSyncCommands(
    ICisaKevCatalogProvider catalog,
    ICisaKevStore kev,
    IThreatSourceSyncStore? sourceSync = null)
{
    public async Task<CisaKevSyncResult> ExecuteAsync(CancellationToken cancellationToken)
    {
        var key = ThreatSourceKeys.CisaKev;
        var previous = sourceSync is null ? null : await sourceSync.GetAsync(key, cancellationToken);
        var timer = Stopwatch.StartNew();
        try
        {
            var entries = await catalog.FetchAsync(cancellationToken);
            var added = await kev.InsertMissingAsync(entries, cancellationToken);
            timer.Stop();
            if (sourceSync is not null)
            {
                var now = DateTime.UtcNow;
                await sourceSync.UpsertAsync(new ThreatSourceSyncState(
                    key, ThreatSourceKinds.CisaKev, now, now, null, null,
                    (int)Math.Min(timer.ElapsedMilliseconds, int.MaxValue), entries.Count, added), cancellationToken);
            }
            return new CisaKevSyncResult(added);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            timer.Stop();
            if (sourceSync is not null)
            {
                var (failureKind, httpStatus) = Failure(exception);
                await sourceSync.UpsertAsync(new ThreatSourceSyncState(
                    key, ThreatSourceKinds.CisaKev, DateTime.UtcNow, previous?.LastSuccessAt,
                    failureKind, httpStatus, (int)Math.Min(timer.ElapsedMilliseconds, int.MaxValue), null, null), cancellationToken);
            }
            throw;
        }
    }

    private static (string Kind, int? HttpStatus) Failure(Exception exception) => exception switch
    {
        InvalidDataException => (ThreatSourceFailureKinds.Parse, null),
        TaskCanceledException => (ThreatSourceFailureKinds.Timeout, null),
        HttpRequestException request when request.StatusCode is { } status =>
            (ThreatSourceFailureKinds.Http, (int)status),
        HttpRequestException => (ThreatSourceFailureKinds.Transport, null),
        _ => (ThreatSourceFailureKinds.Provider, null),
    };
}
