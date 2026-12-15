using System.Net;
using System.Text;
using System.Text.Json;
using NocIfc.Application.Abstractions.Email;
using NocIfc.Application.Features.Identity;
using NocIfc.Application.Features.Reporting;

namespace NocIfc.Application.Features.Email;

public sealed record HazardSitrepSite(string Site, string Priority, string Hazard, string Severity);

// Builds the Regional Grid sitrep emails on the server from structured data, so callers cannot send
// arbitrary HTML or attachment bytes. All supplied text is HTML-encoded or rendered as safe Markdown.
public sealed class RegionalSitrepEmailCommands(IEmailSender emailSender)
{
    private const int MaxRecipients = 20;
    private const int MaxHazardRows = 50;

    public async Task<EmailSendResult> SendExecutiveSitrepAsync(
        string to,
        JsonElement? analytics,
        int p1AtRisk,
        string? briefing,
        string? analystNotes,
        CancellationToken cancellationToken)
    {
        var recipients = Recipients(to);
        var data = analytics ?? default;
        if (data.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.Object)
            || analytics is { } raw && raw.GetRawText().Length > 50_000)
        {
            throw new ArgumentException("analytics must be a JSON object of at most 50,000 characters.");
        }
        if (p1AtRisk is < 0 or > 100_000)
        {
            throw new ArgumentException("p1_at_risk must be between 0 and 100000.");
        }
        if (briefing?.Length > 20_000 || analystNotes?.Length > 10_000)
        {
            throw new ArgumentException("The briefing or analyst notes are too long.");
        }

        var totalSites = Count(data, "total_sites");
        var atRisk = Count(data, "at_risk_sites");
        var riskPct = totalSites > 0 ? Math.Round(atRisk * 100.0 / totalSites, 1) : 0;
        var highestRisk = Label(data, "highest_risk") ?? "None";
        var districts = Distribution(data, "district_distribution", "District");
        var nws = Distribution(data, "nws_distribution", "NWS Alert").Where(row => row.Name != "None").ToArray();

        var html = $"""
            <div style="font-family: Arial, sans-serif; max-width: 800px; margin: 0 auto;">
              <h2 style='color:#2c3e50;'>Executive Grid Threat Report</h2>
              <div style='background:#f8f9fa; padding:15px; border-left:4px solid #d9534f; margin-bottom: 20px;'>
                <b>Total Assets Monitored:</b> {totalSites}<br/>
                <b>Assets at Risk:</b> {atRisk} ({riskPct}%)<br/>
                <b>Critical (P1) Exposures:</b> {p1AtRisk}<br/>
                <b>Highest Threat Level:</b> {Encode(highestRisk)}
              </div>
              <div style="background-color: #ffffff; padding: 15px; border: 1px solid #dee2e6; border-radius: 5px; margin-top: 20px;">
                <h3 style='color:#2980b9; margin-top: 0;'>AI Meteorological Brief</h3>
                <div style='color: #495057; line-height: 1.5;'>{ReportingBroadcastCommands.RenderMarkdown(briefing ?? "")}</div>
              </div>
              <h3 style='color:#2980b9;'>Exposure by District</h3>
              {CountList(districts, "No exposed districts reported.")}
              <h3 style='color:#2980b9;'>Warning and Watch Counts</h3>
              {CountList(nws, "No active watches or warnings reported.")}
              <h3 style='color:#2980b9;'>Analyst Notes</h3>
              <div style='color: #495057; line-height: 1.5;'>{ReportingBroadcastCommands.RenderMarkdown(string.IsNullOrWhiteSpace(analystNotes) ? "None provided." : analystNotes)}</div>
            </div>
            """;
        var csv = new StringBuilder("Section,Name,Count");
        foreach (var row in districts) csv.Append($"\nDistrict,{CsvField(row.Name)},{row.Count}");
        foreach (var row in Distribution(data, "nws_distribution", "NWS Alert")) csv.Append($"\nNWS Alert,{CsvField(row.Name)},{row.Count}");

        return await emailSender.SendHtmlWithAttachmentsAsync(
            recipients,
            "Executive Weather & Infrastructure SitRep",
            html,
            [
                new EmailAttachment("weather-posture.svg", "image/svg+xml", Encoding.UTF8.GetBytes(WarningChartSvg(nws))),
                new EmailAttachment("weather-breakdown.csv", "text/csv", Encoding.UTF8.GetBytes(csv.ToString())),
            ],
            cancellationToken);
    }

    public async Task<EmailSendResult> SendHazardSitrepAsync(
        string to,
        IReadOnlyList<HazardSitrepSite> sites,
        CancellationToken cancellationToken)
    {
        var recipients = Recipients(to);
        if (sites.Count > MaxHazardRows)
        {
            throw new ArgumentException($"At most {MaxHazardRows} sites can be included.");
        }
        if (sites.Any(site => site.Site.Length > 250 || site.Priority.Length > 50
            || site.Hazard.Length > 1_000 || site.Severity.Length > 50))
        {
            throw new ArgumentException("A hazard site row exceeds its field length.");
        }
        const string cell = "padding:8px; border:1px solid #ddd;";
        var rows = string.Concat(sites.Select(site =>
            $"<tr><td style='{cell}'>{Encode(site.Site)}</td><td style='{cell}'>{Encode(site.Priority)}</td>"
            + $"<td style='{cell}'>{Encode(site.Hazard)}</td><td style='{cell}'>{Encode(site.Severity)}</td></tr>"));
        var html = $"""
            <div style="font-family: Arial, sans-serif; max-width: 800px; margin: 0 auto;">
              <h2 style='color:#d9534f;'>URGENT: Active Severe Weather Impacting Operations</h2>
              <table style="width:100%; border-collapse:collapse; margin-top:15px;">
                <tr style="background:#f8f9fa;"><th style="text-align:left; {cell}">Site</th><th style="text-align:left; {cell}">Priority</th><th style="text-align:left; {cell}">Hazard</th><th style="text-align:left; {cell}">Severity</th></tr>
                {rows}
              </table>
            </div>
            """;
        return await emailSender.SendHtmlAsync(
            recipients, "URGENT: Active Severe Weather Impacting Operations", html, cancellationToken);
    }

    private static string Recipients(string to)
    {
        var recipients = EmailAddressRules.ParseList(to, MaxRecipients);
        return recipients.Length == 0
            ? throw new ArgumentException("Enter at least one recipient.")
            : string.Join(", ", recipients);
    }

    private static int Count(JsonElement data, string key)
    {
        if (data.ValueKind != JsonValueKind.Object || !data.TryGetProperty(key, out var value)
            || value.ValueKind == JsonValueKind.Null)
        {
            return 0;
        }
        return value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var count) && count is >= 0 and <= 100_000
            ? count
            : throw new ArgumentException($"analytics.{key} must be an integer between 0 and 100000.");
    }

    private static string? Label(JsonElement data, string key)
    {
        if (data.ValueKind != JsonValueKind.Object || !data.TryGetProperty(key, out var value)
            || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        var label = value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : value.GetRawText();
        return label.Length <= 100 ? label : throw new ArgumentException($"analytics.{key} is too long.");
    }

    // Rows sorted by count descending; zero counts are dropped, matching the Regional Grid view.
    private static IReadOnlyList<(string Name, int Count)> Distribution(JsonElement data, string key, string nameKey)
    {
        if (data.ValueKind != JsonValueKind.Object || !data.TryGetProperty(key, out var value)
            || value.ValueKind != JsonValueKind.Array)
        {
            return [];
        }
        if (value.GetArrayLength() > 500)
        {
            throw new ArgumentException($"analytics.{key} has too many rows.");
        }
        var rows = new List<(string Name, int Count)>();
        foreach (var row in value.EnumerateArray())
        {
            if (row.ValueKind != JsonValueKind.Object) continue;
            var name = row.TryGetProperty(nameKey, out var nameValue) && nameValue.ValueKind == JsonValueKind.String
                ? nameValue.GetString() ?? "Unknown"
                : "Unknown";
            var count = (row.TryGetProperty("Count", out var countValue) || row.TryGetProperty("count", out countValue))
                && countValue.ValueKind == JsonValueKind.Number && countValue.TryGetInt32(out var parsed)
                    ? parsed
                    : 0;
            if (name.Length > 200)
            {
                throw new ArgumentException($"analytics.{key} contains a name longer than 200 characters.");
            }
            if (count > 0) rows.Add((name, count));
        }
        return rows.OrderByDescending(row => row.Count).ToArray();
    }

    private static string CountList(IReadOnlyList<(string Name, int Count)> rows, string empty) =>
        rows.Count == 0
            ? $"<p>{empty}</p>"
            : "<ol>" + string.Concat(rows.Select(row =>
                $"<li><b>{Encode(row.Name)}</b>: {row.Count} site{(row.Count == 1 ? "" : "s")}</li>")) + "</ol>";

    private static string WarningChartSvg(IReadOnlyList<(string Name, int Count)> rows)
    {
        var max = Math.Max(1, rows.Count == 0 ? 1 : rows.Max(row => row.Count));
        var bars = string.Concat(rows.Select((row, index) =>
        {
            var y = 42 + index * 34;
            var width = (int)Math.Round(row.Count * 360.0 / max);
            return $"<text x=\"12\" y=\"{y + 14}\" font-size=\"13\" fill=\"#243447\">{Encode(row.Name)}</text>"
                + $"<rect x=\"130\" y=\"{y}\" width=\"{width}\" height=\"20\" rx=\"4\" fill=\"#2f80ed\"/>"
                + $"<text x=\"{140 + width}\" y=\"{y + 14}\" font-size=\"13\" fill=\"#243447\">{row.Count}</text>";
        }));
        if (bars.Length == 0)
        {
            bars = "<text x=\"12\" y=\"60\" font-size=\"13\" fill=\"#667085\">No active watches or warnings</text>";
        }
        var height = Math.Max(110, 58 + rows.Count * 34);
        return $"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"620\" height=\"{height}\" viewBox=\"0 0 620 {height}\">"
            + "<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>"
            + "<text x=\"12\" y=\"24\" font-size=\"16\" font-weight=\"700\" fill=\"#172b4d\">Weather Warning and Watch Counts</text>"
            + bars + "</svg>";
    }

    // Quotes the field and prefixes spreadsheet formula starters so the CSV cannot run formulas.
    private static string CsvField(string value)
    {
        if (value.Length > 0 && value[0] is '=' or '+' or '-' or '@' or '\t' or '\r') value = "'" + value;
        return $"\"{value.Replace("\"", "\"\"")}\"";
    }

    private static string Encode(string value) => WebUtility.HtmlEncode(value);
}
