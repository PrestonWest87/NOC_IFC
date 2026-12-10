using System.Diagnostics;
using System.Net.Http;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

public sealed class CrimeDataSyncCommands(ICrimeDataSyncProvider provider, IThreatSourceSyncStore? sourceSync = null)
{
    public async Task<CrimeDataSyncOutcome> ExecuteAsync(CancellationToken cancellationToken)
    {
        var key = ThreatSourceKeys.Crime;
        var previous = sourceSync is null ? null : await sourceSync.GetAsync(key, cancellationToken);
        var timer = Stopwatch.StartNew();
        try
        {
            var result = await provider.SyncAsync(cancellationToken);
            timer.Stop();
            if (sourceSync is not null)
            {
                var now = DateTime.UtcNow;
                await sourceSync.UpsertAsync(new ThreatSourceSyncState(
                    key, ThreatSourceKinds.Crime, now, now, null, result.LastHttpStatus,
                    result.LastDurationMs ?? (int)Math.Min(timer.ElapsedMilliseconds, int.MaxValue),
                    result.ItemsSeen, result.AddedCount), cancellationToken);
            }
            return result;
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
                    key, ThreatSourceKinds.Crime, DateTime.UtcNow, previous?.LastSuccessAt,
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
