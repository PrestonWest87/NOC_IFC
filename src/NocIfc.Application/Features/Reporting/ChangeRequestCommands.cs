using System.Text;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Features.Reporting;

/// <summary>Imports the Helix change calendar (replacing the stored one) and reads it back for the Infrastructure tab and brief.</summary>
public sealed class ChangeRequestCommands(IChangeRequestStore store)
{
    // shortcut: assumes Helix exports dates in Central time (the exporting user's zone); add a setting if exports come from other zones.
    public async Task<int> ImportAsync(Stream csv, DateTime nowUtc, CancellationToken cancellationToken)
    {
        string text;
        try
        {
            using var reader = new StreamReader(csv, new UTF8Encoding(false, throwOnInvalidBytes: true), detectEncodingFromByteOrderMarks: true);
            text = await reader.ReadToEndAsync(cancellationToken);
        }
        catch (DecoderFallbackException)
        {
            throw new ArgumentException("The Helix calendar file must be a UTF-8 CSV.");
        }
        var changes = HelixChangeCalendarCsv.Parse(text, SchedulerScheduleClock.CentralTimeZone);
        await store.ReplaceAsync(changes, nowUtc, cancellationToken);
        return changes.Count;
    }

    /// <summary>The stored changes, highest risk first, then by Display ID.</summary>
    public async Task<(IReadOnlyList<ChangeRequest> Changes, DateTime? ImportedAtUtc)> GetAsync(CancellationToken cancellationToken)
    {
        var (changes, importedAt) = await store.GetAsync(cancellationToken);
        return (changes.OrderByDescending(change => change.RiskLevel).ThenBy(change => change.DisplayId, StringComparer.Ordinal).ToArray(), importedAt);
    }
}
