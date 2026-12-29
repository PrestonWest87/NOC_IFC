using System.Globalization;
using System.IO.Compression;
using System.Xml;
using System.Xml.Linq;
using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Features.Reporting;

/// <summary>
/// Reads the SolarWinds "Stability over last 24 Hours" Excel export: one worksheet per metric, its title in the first row
/// (for example "Custom Table for SWF Stability from Last 24 Hours"), a header row with Timestamp, Availability, and the
/// device name (Caption on G&T and Data Center; Full Name, "Node - Interface · Description", on SWF and Network Backbone),
/// plus Average Response Time, % Packet Loss, and Percent Down on some tables, then one row per device and hour. Uses the
/// .xlsx zip/XML format directly, so plain tables only (no formulas or merged cells).
/// </summary>
public static class InfrastructureStabilityWorkbook
{
    public const long MaxFileBytes = 20L * 1024 * 1024;
    // shortcut: each worksheet is loaded whole as XML; stream it with XmlReader if exports outgrow these bounds.
    private const long MaxPartBytes = 64L * 1024 * 1024;
    private const int MaxRowsPerSheet = 100_000;
    public const int MaxNameLength = 255;

    /// <summary>Metric ids and the title keyword that identifies each table.</summary>
    public static readonly IReadOnlyList<(string Id, string TitleKeyword)> Metrics =
        [("swf", "SWF"), ("gt", "G&T"), ("datacenter", "Data Center"), ("backbone", "Backbone")];

    private static readonly XNamespace Main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    private static readonly string[] TimestampFormats = ["M/d/yyyy h:mm tt", "M/d/yyyy h:mm:ss tt", "M/d/yyyy H:mm", "M/d/yyyy H:mm:ss"];

    /// <summary>Parses every worksheet; timestamps are wall times in <paramref name="reportZone"/>. Throws <see cref="ArgumentException"/> with an operator-facing message.</summary>
    public static IReadOnlyList<InfrastructureStabilitySample> Parse(Stream workbook, TimeZoneInfo reportZone)
    {
        ZipArchive archive;
        try
        {
            archive = new ZipArchive(workbook, ZipArchiveMode.Read);
        }
        catch (InvalidDataException)
        {
            throw new ArgumentException("The file is not an Excel (.xlsx) workbook.");
        }
        using (archive)
        {
            var shared = archive.GetEntry("xl/sharedStrings.xml") is { } sharedEntry
                ? Load(sharedEntry).Root?.Elements(Main + "si").Select(Text).ToArray() ?? []
                : [];
            var sheets = archive.Entries
                .Where(entry => entry.FullName.StartsWith("xl/worksheets/", StringComparison.Ordinal)
                    && entry.FullName.EndsWith(".xml", StringComparison.Ordinal))
                .ToArray();
            var samples = sheets.SelectMany(sheet => ParseSheet(Load(sheet), shared, reportZone)).ToArray();
            return samples.Length > 0 ? samples : throw new ArgumentException("The workbook has no stability rows.");
        }
    }

    private static List<InfrastructureStabilitySample> ParseSheet(XDocument sheet, string[] shared, TimeZoneInfo reportZone)
    {
        var rows = sheet.Root?.Element(Main + "sheetData")?.Elements(Main + "row")
            .Select(row => (Number: (string?)row.Attribute("r") ?? "?", Cells: Cells(row, shared)))
            .Where(row => row.Cells.Values.Any(value => value.Length > 0))
            .ToList() ?? [];
        if (rows.Count == 0) return [];
        if (rows.Count > MaxRowsPerSheet) throw new ArgumentException($"A worksheet has more than {MaxRowsPerSheet:N0} rows.");

        var title = rows[0].Cells.Values.First(value => value.Length > 0);
        var metric = Metrics.FirstOrDefault(item => title.Contains(item.TitleKeyword, StringComparison.OrdinalIgnoreCase)).Id
            ?? throw new ArgumentException($"Unrecognized report table \"{Bound(title)}\". Expected SWF, G&T, Data Center, or Network Backbone stability.");
        var headerIndex = rows.FindIndex(row => ColumnOf(row.Cells, "Timestamp") >= 0 && ColumnOf(row.Cells, "Availability") >= 0);
        if (headerIndex < 0) throw new ArgumentException($"\"{Bound(title)}\" has no Timestamp and Availability header row.");
        var captionColumn = ColumnOf(rows[headerIndex].Cells, "Caption");
        var fullNameColumn = ColumnOf(rows[headerIndex].Cells, "Full Name");
        if (captionColumn < 0 && fullNameColumn < 0) throw new ArgumentException($"\"{Bound(title)}\" has no Caption or Full Name column.");
        var timestampColumn = ColumnOf(rows[headerIndex].Cells, "Timestamp");
        var availabilityColumn = ColumnOf(rows[headerIndex].Cells, "Availability");
        var responseTimeColumn = ColumnOf(rows[headerIndex].Cells, "Average Response Time");
        var packetLossColumn = ColumnOf(rows[headerIndex].Cells, "% Packet Loss");
        var percentDownColumn = ColumnOf(rows[headerIndex].Cells, "Percent Down");

        var samples = new List<InfrastructureStabilitySample>();
        foreach (var (number, cells) in rows.Skip(headerIndex + 1))
        {
            var timestamp = cells.GetValueOrDefault(timestampColumn, "");
            var availability = cells.GetValueOrDefault(availabilityColumn, "");
            if (timestamp.Length == 0 && availability.Length == 0) continue;
            var (node, @interface, description) = captionColumn >= 0
                ? (cells.GetValueOrDefault(captionColumn, ""), "", "")
                : SplitFullName(cells.GetValueOrDefault(fullNameColumn, ""));
            if (node.Length == 0) throw new ArgumentException($"\"{Bound(title)}\" row {number} has no device name.");
            if (node.Length > MaxNameLength || @interface.Length > MaxNameLength || description.Length > MaxNameLength)
                throw new ArgumentException($"\"{Bound(title)}\" row {number} has a device name longer than {MaxNameLength} characters.");
            samples.Add(new InfrastructureStabilitySample(
                metric,
                ParseTimestamp(timestamp, reportZone) ?? throw new ArgumentException($"\"{Bound(title)}\" row {number} has an unreadable timestamp \"{Bound(timestamp)}\"."),
                ParsePercent(availability) ?? throw Invalid(title, number, "Availability", availability),
                Optional(cells, responseTimeColumn, title, number, "Average Response Time", ParseMilliseconds),
                Optional(cells, packetLossColumn, title, number, "% Packet Loss", ParsePercent),
                Optional(cells, percentDownColumn, title, number, "Percent Down", ParsePercent),
                node, @interface, description));
        }
        return samples;
    }

    /// <summary>Splits "XX-Site-RT - GigabitEthernet0/0/0 · SWF-HWY-A" at the first " - " and the first " · "; missing parts are empty.</summary>
    public static (string Node, string Interface, string Description) SplitFullName(string fullName)
    {
        var dash = fullName.IndexOf(" - ", StringComparison.Ordinal);
        if (dash < 0) return (fullName, "", "");
        var rest = fullName[(dash + 3)..];
        var dot = rest.IndexOf(" \u00B7 ", StringComparison.Ordinal);
        return dot < 0
            ? (fullName[..dash].Trim(), rest.Trim(), "")
            : (fullName[..dash].Trim(), rest[..dot].Trim(), rest[(dot + 3)..].Trim());
    }

    private static DateTime? ParseTimestamp(string text, TimeZoneInfo zone)
    {
        DateTime local;
        if (DateTime.TryParseExact(text, TimestampFormats, CultureInfo.InvariantCulture, DateTimeStyles.AllowWhiteSpaces, out var parsed))
        {
            local = parsed;
        }
        else if (double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var serial) && serial is > 0 and < 2958466)
        {
            local = DateTime.FromOADate(serial); // a date cell exported as an Excel serial number
        }
        else
        {
            return null;
        }
        local = DateTime.SpecifyKind(local, DateTimeKind.Unspecified);
        // A wall time skipped by the spring-forward change cannot be a real sample.
        return zone.IsInvalidTime(local) ? null : TimeZoneInfo.ConvertTimeToUtc(local, zone);
    }

    /// <summary>An optional column's value: null when the table lacks the column or the cell is blank.</summary>
    private static double? Optional(Dictionary<int, string> cells, int column, string title, string row, string header, Func<string, double?> parse)
    {
        var text = column < 0 ? "" : cells.GetValueOrDefault(column, "");
        return text.Length == 0 ? null : parse(text) ?? throw Invalid(title, row, header, text);
    }

    private static ArgumentException Invalid(string title, string row, string header, string value) =>
        new($"\"{Bound(title)}\" row {row} has a {header} value \"{Bound(value)}\" that is out of range or not a number.");

    private static double? ParseMilliseconds(string text) =>
        double.TryParse(text.Replace("ms", "", StringComparison.OrdinalIgnoreCase).Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var value)
            && double.IsFinite(value) && value >= 0
            ? value
            : null;

    private static double? ParsePercent(string text) =>
        double.TryParse(text.TrimEnd('%', ' '), NumberStyles.Float, CultureInfo.InvariantCulture, out var value) && value is >= 0 and <= 100
            ? value
            : null;

    private static int ColumnOf(Dictionary<int, string> cells, string header) =>
        cells.FirstOrDefault(cell => string.Equals(cell.Value, header, StringComparison.OrdinalIgnoreCase), new(-1, "")).Key;

    private static Dictionary<int, string> Cells(XElement row, string[] shared)
    {
        var cells = new Dictionary<int, string>();
        var position = 0;
        foreach (var cell in row.Elements(Main + "c"))
        {
            position = ColumnIndex((string?)cell.Attribute("r")) ?? position;
            cells[position++] = ((string?)cell.Attribute("t") switch
            {
                "s" => int.TryParse(cell.Element(Main + "v")?.Value, out var index) && index >= 0 && index < shared.Length ? shared[index] : "",
                "inlineStr" => Text(cell.Element(Main + "is")),
                _ => cell.Element(Main + "v")?.Value ?? "",
            }).Trim();
        }
        return cells;
    }

    /// <summary>Zero-based column of a cell reference such as "B12".</summary>
    private static int? ColumnIndex(string? reference)
    {
        var letters = reference?.TakeWhile(char.IsAsciiLetter).ToArray() ?? [];
        return letters.Length is 0 or > 3 ? null : letters.Aggregate(0, (index, letter) => index * 26 + char.ToUpperInvariant(letter) - 'A' + 1) - 1;
    }

    private static string Text(XElement? element) =>
        element is null ? "" : string.Concat(element.Descendants(Main + "t").Select(text => text.Value));

    /// <summary>Loads one workbook part, refusing parts that inflate past the bound (zip bombs) and DTDs.</summary>
    private static XDocument Load(ZipArchiveEntry entry)
    {
        if (entry.Length > MaxPartBytes) throw new ArgumentException("The workbook is too large to import.");
        using var buffer = new MemoryStream();
        using (var source = entry.Open())
        {
            var chunk = new byte[81920];
            int read;
            while ((read = source.Read(chunk, 0, chunk.Length)) > 0)
            {
                if (buffer.Length + read > MaxPartBytes) throw new ArgumentException("The workbook is too large to import.");
                buffer.Write(chunk, 0, read);
            }
        }
        buffer.Position = 0;
        try
        {
            using var reader = XmlReader.Create(buffer, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            return XDocument.Load(reader);
        }
        catch (XmlException)
        {
            throw new ArgumentException("The workbook is damaged and could not be read.");
        }
    }

    private static string Bound(string value) => value.Length <= 80 ? value : value[..80] + "…";
}
