using System.Globalization;
using System.Text.RegularExpressions;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Features.Reporting;

/// <summary>A MOP drafted from a Fiber Maintenance Notification; the operator reviews it before adding. Null fields were not found.</summary>
public sealed record MopSuggestion(
    int EmailId, string Status, string Subject, DateTime? SentUtc, DateTime? ScheduledUtc,
    string WorkOrders, string Summary, string? Level, DateOnly? Date, string Description);

/// <summary>
/// Validates, adds, lists, and deletes the Intrusive MOPs shown on the Infrastructure tab and summarized in its brief, and
/// drafts suggestions from sent or scheduled Fiber Maintenance Notification emails.
/// </summary>
public sealed partial class IntrusiveMopCommands(IIntrusiveMopStore store)
{
    public const int MaxWorkOrdersLength = 500;
    public const int MaxSummaryLength = 1000;
    public const int MaxDescriptionLength = 4000;
    public const int ListLimit = 500;
    // Fiber Maintenance Notifications created in the last 60 days, whose work is no more than 7 days past, are suggested.
    public const int SuggestionLookbackDays = 60;
    public const int SuggestionStaleDays = 7;
    public const int MaxSuggestions = 20;
    public static readonly string[] Levels = ["Low", "Medium", "High"];

    /// <summary>Throws <see cref="ArgumentException"/> with an operator-facing message when a field is missing or invalid.</summary>
    public Task<IntrusiveMop> AddAsync(
        string? workOrders, string? summary, string? level, string? date, string? description, string createdBy, DateTime nowUtc,
        CancellationToken cancellationToken, int? sourceEmailId = null)
    {
        var normalizedLevel = Levels.FirstOrDefault(candidate => string.Equals(candidate, level?.Trim(), StringComparison.OrdinalIgnoreCase))
            ?? throw new ArgumentException("Level must be Low, Medium, or High.");
        if (!DateOnly.TryParseExact(date?.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day))
            throw new ArgumentException("Date must be a calendar date (YYYY-MM-DD).");
        if (day.Year is < 2000 or > 2100) throw new ArgumentException("Date must be between 2000 and 2100.");
        if (sourceEmailId is <= 0) throw new ArgumentException("source_email_id must be a positive email id.");
        var mop = new IntrusiveMop(0,
            Required(workOrders, "Work orders", MaxWorkOrdersLength),
            Required(summary, "Summary", MaxSummaryLength),
            normalizedLevel, day,
            Required(description, "Description", MaxDescriptionLength),
            createdBy, nowUtc, sourceEmailId);
        return store.AddAsync(mop, cancellationToken);
    }

    public Task<bool> DeleteAsync(int id, CancellationToken cancellationToken) => store.DeleteAsync(id, cancellationToken);

    public Task<IReadOnlyList<IntrusiveMop>> ListAsync(DateOnly? fromDate, CancellationToken cancellationToken) =>
        store.ListAsync(fromDate, ListLimit, cancellationToken);

    /// <summary>
    /// Drafts a MOP from each recent Fiber Maintenance Notification not yet added: work orders from the ticket/change
    /// reference, summary from the ticket title (or planned work, or subject), level from Risk (None reads as Low), date
    /// from the maintenance start (or the scheduled send), and a description of the work, window, disruption, MOP type,
    /// and expected impact. Notices whose work started more than <see cref="SuggestionStaleDays"/> days ago are skipped.
    /// </summary>
    public async Task<IReadOnlyList<MopSuggestion>> SuggestFromFiberMaintenanceAsync(DateTime nowUtc, CancellationToken cancellationToken)
    {
        var today = DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(nowUtc, SchedulerScheduleClock.CentralTimeZone));
        var sources = await store.GetFiberMaintenanceSourcesAsync(nowUtc.AddDays(-SuggestionLookbackDays), MaxSuggestions * 2, cancellationToken);
        return sources.Select(Suggest)
            .Where(suggestion => suggestion.Date is not { } day || day >= today.AddDays(-SuggestionStaleDays))
            .Take(MaxSuggestions)
            .ToArray();
    }

    public static MopSuggestion Suggest(MopSuggestionSource source)
    {
        string Field(string key) => source.Fields.TryGetValue(key, out var value) ? value.Trim() : "";
        var risk = Field("impact");
        var level = string.Equals(risk, "None", StringComparison.OrdinalIgnoreCase) ? "Low"
            : Levels.FirstOrDefault(candidate => string.Equals(candidate, risk, StringComparison.OrdinalIgnoreCase));
        var date = ComposerDate(Field("start_time"))
            ?? (source.ScheduledUtc is { } scheduled ? DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(scheduled, SchedulerScheduleClock.CentralTimeZone)) : null);
        var window = (Field("start_time"), Field("end_time")) switch
        {
            ("", "") => "",
            (var start, "") => $"Window: starts {start}",
            ("", var end) => $"Window: ends {end}",
            var (start, end) => $"Window: {start} to {end}",
        };
        string Labeled(string label, string key) => Field(key) is { Length: > 0 } value ? $"{label}: {value}" : "";
        var description = string.Join("\n", new[]
        {
            Field("work_scope"), window, Labeled("Disruption", "disruption"), Labeled("MOP type", "mop_type"), Labeled("Expected impact", "expected_impact"),
        }.Where(line => line.Length > 0));
        var summary = new[] { Field("ticket_title"), Field("work_scope"), source.Subject.Trim() }.FirstOrDefault(value => value.Length > 0) ?? "";
        return new MopSuggestion(source.EmailId, source.Status, source.Subject, source.SentUtc, source.ScheduledUtc,
            Cut(Field("reference"), MaxWorkOrdersLength), Cut(summary, MaxSummaryLength), level, date, Cut(description, MaxDescriptionLength));
    }

    // The composer stores calendar picks as "MM/dd/yy hh:mm tt", sometimes followed by a time-zone label; read the wall date as typed.
    private static DateOnly? ComposerDate(string value)
    {
        var match = ComposerTimestamp().Match(value);
        if (match.Success && DateTime.TryParseExact(match.Value, ["MM/dd/yy hh:mm tt", "MM/dd/yy h:mm tt"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var composed))
            return DateOnly.FromDateTime(composed);
        return DateTime.TryParseExact(value, ["yyyy-MM-dd'T'HH:mm", "yyyy-MM-dd HH:mm", "yyyy-MM-dd"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var iso)
            ? DateOnly.FromDateTime(iso) : null;
    }

    [GeneratedRegex(@"^\d{2}/\d{2}/\d{2} \d{1,2}:\d{2} [AP]M", RegexOptions.IgnoreCase)]
    private static partial Regex ComposerTimestamp();

    private static string Cut(string value, int max) => value.Length > max ? value[..max] : value;

    private static string Required(string? value, string name, int max)
    {
        var text = value?.Trim() ?? "";
        if (text.Length == 0) throw new ArgumentException($"{name} is required.");
        if (text.Length > max) throw new ArgumentException($"{name} must be {max:N0} characters or fewer.");
        return text;
    }
}
