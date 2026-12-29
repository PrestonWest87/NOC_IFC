using System.Globalization;
using System.Text.RegularExpressions;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Features.Reporting;

/// <summary>
/// Parses the Helix change calendar CSV export. The header row must name Display ID, Summary, Status, and Risk Level
/// (any order, case-insensitive); Start date and End date are read when present, and other columns are ignored.
/// Throws <see cref="ArgumentException"/> with an operator-facing message.
/// </summary>
public static partial class HelixChangeCalendarCsv
{
    public const int MaxFileBytes = 2 * 1024 * 1024;
    public const int MaxRows = 5_000;
    private const int MaxSummaryLength = 1_000;
    private const int MaxStatusLength = 100;

    private static readonly string[] Columns = ["Display ID", "Summary", "Status", "Risk Level"];
    private static readonly string[] DateColumns = ["Start date", "End date"];
    // Helix exports "Dec 21, 2026, 12:00 PM"; the others cover the same export opened and re-saved in Excel.
    private static readonly string[] DateFormats = ["MMM d, yyyy, h:mm tt", "MMM d, yyyy h:mm tt", "M/d/yyyy h:mm tt", "M/d/yyyy H:mm"];

    /// <summary>Risk levels 1-2 are Low, 3 Medium, 4-5 High.</summary>
    public static string RiskBand(int riskLevel) => riskLevel switch { <= 2 => "Low", 3 => "Medium", _ => "High" };

    /// <summary>
    /// The changes in file order, with dates read as wall times in <paramref name="exportZone"/>. A CRQ listed more than
    /// once (one row per calendar day) keeps its first row.
    /// </summary>
    public static IReadOnlyList<ChangeRequest> Parse(string text, TimeZoneInfo exportZone)
    {
        var rows = CsvRecordParser.Read(text);
        if (rows.Count == 0) throw new ArgumentException("The Helix calendar file is empty.");
        var header = rows[0].Select(cell => cell.Trim()).ToList();
        var index = Columns.Concat(DateColumns).ToDictionary(column => column, column => header.FindIndex(cell => cell.Equals(column, StringComparison.OrdinalIgnoreCase)));
        var missing = Columns.Where(column => index[column] < 0).ToArray();
        if (missing.Length > 0) throw new ArgumentException($"The Helix calendar file is missing the {string.Join(", ", missing)} column(s).");

        var changes = new List<ChangeRequest>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var rowIndex = 1; rowIndex < rows.Count; rowIndex++)
        {
            var row = rows[rowIndex];
            string Cell(string column) => index[column] >= 0 && index[column] < row.Count ? row[index[column]].Trim() : "";
            if (Columns.All(column => Cell(column).Length == 0)) continue;
            var rowNumber = rowIndex + 1;

            var displayId = Cell("Display ID").ToUpperInvariant();
            if (!DisplayIdPattern().IsMatch(displayId)) throw new ArgumentException($"Row {rowNumber}: Display ID \"{Bound(displayId)}\" is not CRQ followed by 12 digits.");
            var summary = Cell("Summary");
            if (summary.Length is 0 or > MaxSummaryLength) throw new ArgumentException($"Row {rowNumber}: Summary is required and at most {MaxSummaryLength} characters.");
            var status = Cell("Status");
            if (status.Length is 0 or > MaxStatusLength) throw new ArgumentException($"Row {rowNumber}: Status is required and at most {MaxStatusLength} characters.");
            var risk = RiskPattern().Match(Cell("Risk Level"));
            if (!risk.Success) throw new ArgumentException($"Row {rowNumber}: Risk Level \"{Bound(Cell("Risk Level"))}\" is not \"Risk Level 1\" through \"Risk Level 5\".");

            var start = Date("Start date");
            var end = Date("End date");
            if (start > end) throw new ArgumentException($"Row {rowNumber}: End date is before Start date.");

            if (!seen.Add(displayId)) continue;
            changes.Add(new ChangeRequest(displayId, summary, status, risk.Groups[1].Value[0] - '0', start, end));

            DateTime? Date(string column)
            {
                var value = Cell(column);
                if (value.Length == 0) return null;
                if (!DateTime.TryParseExact(value, DateFormats, CultureInfo.InvariantCulture, DateTimeStyles.AllowWhiteSpaces, out var local)
                    || exportZone.IsInvalidTime(local))
                {
                    throw new ArgumentException($"Row {rowNumber}: {column} \"{Bound(value)}\" is not a date like \"Dec 21, 2026, 12:00 PM\".");
                }
                return TimeZoneInfo.ConvertTimeToUtc(local, exportZone);
            }
            if (changes.Count > MaxRows) throw new ArgumentException($"The Helix calendar file can contain at most {MaxRows} change requests.");
        }
        return changes;
    }

    private static string Bound(string value) => value.Length <= 40 ? value : value[..40] + "…";

    [GeneratedRegex(@"^CRQ\d{12}$", RegexOptions.CultureInvariant)]
    private static partial Regex DisplayIdPattern();

    [GeneratedRegex(@"^Risk Level\s*([1-5])$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex RiskPattern();
}
