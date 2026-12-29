using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using NocIfc.Application.Abstractions.Email;
using NocIfc.Application.Features.Identity;
using NocIfc.Application.Features.Regional;
using NocIfc.Application.Features.Reporting;

namespace NocIfc.Application.Features.Email;

public sealed record HazardSitrepSite(
    string Site,
    string Priority,
    string Hazard,
    string Severity,
    string SiteType = "Unspecified",
    string District = "Unknown");

// Builds the Regional Grid sitrep emails on the server from structured data, so callers cannot send
// arbitrary HTML or attachment bytes. All supplied text is HTML-encoded or rendered as safe Markdown.
public sealed class RegionalSitrepEmailCommands(IEmailSender emailSender)
{
    private const int MaxRecipients = 20;
    private const int MaxHazardRows = 50;
    private static readonly string[] SiteTypeColors =
    [
        "#2878c8", "#2f855a", "#c05621", "#805ad5", "#c53030",
        "#0987a0", "#b7791f", "#4a5568",
    ];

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

    public async Task<EmailSendResult> SendForecastDaySitrepAsync(
        string to,
        string? date,
        JsonElement? forecastData,
        string? briefing,
        string? analystNotes,
        CancellationToken cancellationToken)
    {
        var recipients = Recipients(to);
        var report = ForecastDayReportData.Parse(date, forecastData);
        if (briefing?.Length > 20_000 || analystNotes?.Length > 10_000)
        {
            throw new ArgumentException("The forecast brief or analyst notes are too long.");
        }

        return await emailSender.SendHtmlAsync(
            recipients,
            $"Selected-Day Weather Outlook — {report.Date:yyyy-MM-dd}",
            ForecastSummaryHtml(report, briefing, analystNotes),
            cancellationToken);
    }

    public async Task<EmailSendResult> SendHazardSitrepAsync(
        string to,
        IReadOnlyList<HazardSitrepSite> sites,
        IReadOnlyList<string> siteTypeScope,
        CancellationToken cancellationToken)
    {
        var recipients = Recipients(to);
        if (siteTypeScope.Count > 20)
        {
            throw new ArgumentException("site_type_scope must contain at most 20 unique site types of at most 120 characters.");
        }
        var normalizedScope = siteTypeScope.Select(type => type?.Trim() ?? "").ToArray();
        if (normalizedScope.Any(type => string.IsNullOrWhiteSpace(type) || type.Length > 120)
            || normalizedScope.Distinct(StringComparer.OrdinalIgnoreCase).Count() != normalizedScope.Length)
        {
            throw new ArgumentException("site_type_scope must contain at most 20 unique site types of at most 120 characters.");
        }
        if (sites.Count > MaxHazardRows)
        {
            throw new ArgumentException($"At most {MaxHazardRows} sites can be included.");
        }
        if (sites.Any(site => site.Site.Length > 250 || site.Priority.Length > 50
            || site.SiteType.Length > 120 || site.District.Length > 120
            || site.Hazard.Length > 1_000 || site.Severity.Length > 50))
        {
            throw new ArgumentException("A hazard site row exceeds its field length.");
        }
        if (normalizedScope.Length > 0
            && sites.Any(site => !normalizedScope.Contains(site.SiteType.Trim(), StringComparer.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("Every supplied site must belong to site_type_scope.");
        }
        var scope = normalizedScope.Length > 0
            ? string.Join(", ", normalizedScope)
            : "All site types in the current Hazard Analytics view";
        const string cell = "padding:8px; border:1px solid #ddd;";
        var rows = string.Concat(sites.Select(site =>
            $"<tr><td style='{cell}'>{Encode(site.Site)}</td><td style='{cell}'>{Encode(site.SiteType)}</td>"
            + $"<td style='{cell}'>{Encode(site.District)}</td><td style='{cell}'>{Encode(site.Priority)}</td>"
            + $"<td style='{cell}'>{Encode(site.Hazard)}</td><td style='{cell}'>{Encode(site.Severity)}</td></tr>"));
        var html = $"""
            <div style="font-family: Arial, sans-serif; max-width: 800px; margin: 0 auto;">
              <h2 style='color:#2c3e50;'>Regional Grid Weather &amp; Hazard Situation Report</h2>
              <p><b>Site-type scope:</b> {Encode(scope)}</p>
              <p>Current rows show mapped hazard intersections for situational awareness. A geometry match does not confirm facility damage, outage, or operational impact.</p>
              <table style="width:100%; border-collapse:collapse; margin-top:15px;">
                <tr style="background:#f8f9fa;"><th style="text-align:left; {cell}">Site</th><th style="text-align:left; {cell}">Site type</th><th style="text-align:left; {cell}">District</th><th style="text-align:left; {cell}">Priority</th><th style="text-align:left; {cell}">Mapped hazard</th><th style="text-align:left; {cell}">Source severity</th></tr>
                {(sites.Count > 0 ? rows : $"<tr><td style='{cell}' colspan='6'>No current mapped intersections are available in this scope.</td></tr>")}
              </table>
            </div>
            """;
        return await emailSender.SendHtmlAsync(
            recipients, "Regional Grid Weather & Hazard Situation Report", html, cancellationToken);
    }

    public Task<EmailSendResult> SendHazardSitrepAsync(
        string to,
        IReadOnlyList<HazardSitrepSite> sites,
        CancellationToken cancellationToken) =>
        SendHazardSitrepAsync(to, sites, [], cancellationToken);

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


    private static string ForecastSummaryHtml(
        ForecastDayReportData report,
        string? briefing,
        string? analystNotes)
    {
        var dateLabel = report.Date.ToString("ddd, MMM d yyyy", CultureInfo.InvariantCulture);
        var selectedTypes = report.SiteTypeBreakdowns.Select(item => item.SiteType).ToArray();
        var scopeLabel = selectedTypes.Length > 0
            ? $"Selected site types only: {string.Join(", ", selectedTypes)}"
            : "All authorized site types";
        var scopeDescription = selectedTypes.Length > 0
            ? "All totals and priority charts below are limited to these selected types."
            : "All totals and priority charts below cover the authorized site types.";
        var coverageBars = report.PriorityBreakdown.Select(row => new ForecastChartBar(
            row.Priority,
            row.ForecastedSiteCount,
            $"{row.ForecastedSiteCount} / {row.SiteCount}",
            PriorityColor(row.Priority))).ToArray();
        var precipitationBars = report.PriorityBreakdown.Select(row => new ForecastChartBar(
            row.Priority,
            row.AveragePeakPrecipitation,
            row.AveragePeakPrecipitation.HasValue ? $"{FormatPercent(row.AveragePeakPrecipitation)} average peak" : "No POP data",
            "#2878c8")).ToArray();
        var conditionBars = report.ConditionMentions
            .Where(condition => condition.Count > 0)
            .SelectMany(condition => condition.ByPriority
                .Where(priority => priority.Count > 0)
                .Select(priority => new ForecastChartBar(
                    $"{priority.Priority} · {condition.Label}",
                    priority.Count,
                    $"{priority.Count} site{(priority.Count == 1 ? "" : "s")}",
                    PriorityColor(priority.Priority))))
            .ToArray();

        var briefHtml = string.IsNullOrWhiteSpace(briefing)
            ? "<p>No AI day-specific brief was generated. Forecast metrics and charts follow.</p>"
            : ReportingBroadcastCommands.RenderMarkdown(briefing);
        var notesHtml = ReportingBroadcastCommands.RenderMarkdown(
            string.IsNullOrWhiteSpace(analystNotes) ? "No analyst notes were provided." : analystNotes);

        return $"""
            <div style="font-family:Arial,sans-serif;max-width:820px;margin:0 auto;color:#243447;line-height:1.45;">
              <h2 style="margin-bottom:4px;color:#172b4d;">Selected-Day Weather Outlook</h2>
              <p style="margin-top:0;color:#667085;">{Encode(dateLabel)} · National Weather Service point forecasts and Storm Prediction Center outlooks</p>
              <p style="margin:0 0 14px;padding:9px 12px;background:#eef6ff;border-left:4px solid #2878c8;color:#243447;">
                <b>Report scope:</b> {Encode(scopeLabel)}. {Encode(scopeDescription)}
              </p>

              <section style="margin:14px 0;padding:15px 16px;background:#f8fafc;border:1px solid #dfe5ec;border-left:4px solid #2878c8;border-radius:4px;">
                <h3 style="margin:0 0 8px;color:#1d4ed8;">Selected-day AI brief</h3>
                <div style="color:#334155;line-height:1.6;">{briefHtml}</div>
              </section>
              <section style="margin:14px 0;padding:15px 16px;background:#fff;border:1px solid #dfe5ec;border-left:4px solid #64748b;border-radius:4px;">
                <h3 style="margin:0 0 8px;color:#334155;">Analyst notes</h3>
                <div style="color:#475569;line-height:1.6;">{notesHtml}</div>
              </section>

              <table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;border-collapse:collapse;margin:14px 0;">
                <tr>
                  {ForecastMetric("Sites in report scope", report.SiteCount.ToString(CultureInfo.InvariantCulture))}
                  {ForecastMetric("Sites with a daily forecast", report.ForecastedSiteCount.ToString(CultureInfo.InvariantCulture))}
                  {ForecastMetric("Sites with precipitation chance", report.PrecipitationSiteCount.ToString(CultureInfo.InvariantCulture))}
                  {ForecastMetric("Average peak precipitation chance", FormatPercent(report.AveragePeakPrecipitation))}
                </tr>
              </table>

              {ForecastBarChart(
                  "Forecast coverage by priority",
                  $"Forecasted locations / tracked locations in each priority group. {scopeDescription}",
                  coverageBars,
                  "No selected-day site forecasts are available.")}
              {ForecastBarChart(
                  "Average peak precipitation chance by priority",
                  $"Average of each site's highest NWS precipitation probability across this calendar day. {scopeDescription}",
                  precipitationBars,
                  "No precipitation-probability values are available.",
                  scaleMaximum: 100)}
              {ForecastBarChart(
                  "Forecast-text condition mentions by priority",
                  $"Keyword mentions in NWS forecast text; these are descriptive indicators, not a severity score. {scopeDescription}",
                  conditionBars,
                  "No storm, rain/flood, snow/ice, wind, temperature-extreme, or fire-weather mentions were found.")}

              {ForecastSiteTypeHtml(report.SiteTypeBreakdowns)}
              {ForecastSpcHtml(report.Spc)}

              <p style="margin-top:18px;font-size:11px;color:#667085;">
                Sources: <a href="https://api.weather.gov">NWS</a> and
                <a href="https://www.spc.noaa.gov/products/outlook/">SPC</a>.
                SPC probabilities describe the chance of an event within 25 miles of a point, not facility-specific odds.
                Site matches use point-in-polygon checks at authorized site coordinates. Earthquakes, active fires, and
                current NWS alerts are not forecasts and are not represented as future events in this report.
              </p>
            </div>
            """;
    }

    private static string ForecastSiteTypeHtml(IReadOnlyList<ForecastSiteTypeReportData> siteTypes)
    {
        if (siteTypes.Count == 0) return "";

        var typeColors = siteTypes
            .Select((siteType, index) => (siteType.SiteType, Color: SiteTypeColor(index)))
            .ToDictionary(item => item.SiteType, item => item.Color, StringComparer.Ordinal);
        var coverageBars = siteTypes.Select(siteType => new ForecastChartBar(
            siteType.SiteType,
            siteType.ForecastedSiteCount,
            $"{siteType.ForecastedSiteCount} / {siteType.SiteCount}",
            typeColors[siteType.SiteType])).ToArray();
        var precipitationBars = siteTypes.Select(siteType => new ForecastChartBar(
            siteType.SiteType,
            siteType.AveragePeakPrecipitation,
            siteType.AveragePeakPrecipitation.HasValue
                ? $"{FormatPercent(siteType.AveragePeakPrecipitation)} average peak"
                : "No POP data",
            typeColors[siteType.SiteType])).ToArray();
        var precipitationSiteCountBars = siteTypes.Select(siteType => new ForecastChartBar(
            siteType.SiteType,
            siteType.PrecipitationSiteCount,
            $"{siteType.PrecipitationSiteCount} site{(siteType.PrecipitationSiteCount == 1 ? "" : "s")} with nonzero chance",
            typeColors[siteType.SiteType])).ToArray();
        var conditionBars = siteTypes
            .SelectMany(siteType => siteType.ConditionMentions
                .Where(condition => condition.Count > 0)
                .Select(condition => new ForecastChartBar(
                    $"{siteType.SiteType} · {condition.Label}",
                    condition.Count,
                    $"{condition.Count} site{(condition.Count == 1 ? "" : "s")}",
                    typeColors[siteType.SiteType])))
            .ToArray();

        return $"""
            <section style="margin-top:20px;padding:12px;border:1px solid #dfe5ec;border-radius:4px;">
              <h3 style="margin:0;color:#2980b9;">Selected site-type breakdowns</h3>
              <p style="font-size:11px;color:#667085;">
                These comparisons cover only the selected site types available to the authenticated user. Site-type totals
                are aggregates, not facility-specific forecasts.
              </p>
              {ForecastBarChart(
                  "Forecast coverage by selected site type",
                  "Forecasted sites / authorized tracked sites of each selected type.",
                  coverageBars,
                  "No selected-type forecast coverage is available.")}
              {ForecastBarChart(
                  "Average peak precipitation chance by selected site type",
                  "Average of each site's highest NWS precipitation probability across this calendar day.",
                  precipitationBars,
                  "No selected-type precipitation-probability values are available.",
                  scaleMaximum: 100)}
              {ForecastBarChart(
                  "Sites with nonzero precipitation chance by selected site type",
                  "Count of selected-type sites with a daily peak NWS precipitation probability above zero.",
                  precipitationSiteCountBars,
                  "No selected-type precipitation-probability values are available.")}
              {ForecastBarChart(
                  "Forecast-text condition mentions by selected site type",
                  "Keyword mentions in NWS forecast text; categories can overlap and are not severity scores.",
                  conditionBars,
                  "No storm, rain/flood, snow/ice, wind, temperature-extreme, or fire-weather mentions were found for selected types.")}
              {ForecastSiteTypeSpcHtml(siteTypes)}
            </section>
            """;
    }

    private static string ForecastSiteTypeSpcHtml(IReadOnlyList<ForecastSiteTypeReportData> siteTypes)
    {
        var withSpc = siteTypes.Where(siteType => siteType.Spc is not null).ToArray();
        if (withSpc.Length == 0)
        {
            return """
                <section style="margin-top:14px;padding:12px;border:1px solid #dfe5ec;border-radius:4px;">
                  <h4 style="margin:0;color:#243447;">SPC context by selected site type</h4>
                  <p style="font-size:11px;color:#667085;">Site-matched SPC products are available for Days 1–3 only.</p>
                </section>
                """;
        }

        var dayIndex = withSpc[0].Spc!.DayIndex;
        var statuses = string.Join("; ", withSpc.Select(siteType =>
        {
            var spc = siteType.Spc!;
            return $"{Encode(siteType.SiteType)}: overall {Encode(StatusLabel(spc.Status))}, "
                + $"categorical {Encode(StatusLabel(spc.CategoricalStatus))}";
        }));
        var categoricalAvailable = withSpc.Any(siteType => siteType.Spc!.CategoricalStatus != "unavailable");
        var hazardFeedsAvailable = withSpc.Any(siteType =>
            siteType.Spc!.Hazards.Any(hazard => hazard.Status != "unavailable"));
        var categoryBars = withSpc
            .SelectMany(siteType =>
            {
                var spc = siteType.Spc!;
                return spc.Categorical
                .Where(category => spc.CategoricalStatus != "unavailable"
                    && category.Category != "None" && category.SiteCount > 0)
                .Select(category => new ForecastChartBar(
                    $"{siteType.SiteType} · {category.Category}",
                    category.SiteCount,
                    $"{category.SiteCount} site{(category.SiteCount == 1 ? "" : "s")}",
                    CategoryColor(category.Category)));
            })
            .ToArray();
        var probabilityBars = withSpc
            .SelectMany(siteType => siteType.Spc!.Hazards
                .Where(hazard => hazard.Status is not "unavailable")
                .Where(hazard => hazard.MaximumProbability.HasValue || hazard.ProbabilitySiteCount > 0)
                .Select(hazard => new ForecastChartBar(
                    $"{siteType.SiteType} · {hazard.Name}",
                    hazard.MaximumProbability,
                    hazard.MaximumProbability.HasValue
                        ? $"{FormatPercent(hazard.MaximumProbability)} · {hazard.ProbabilitySiteCount} site{(hazard.ProbabilitySiteCount == 1 ? "" : "s")}"
                        : $"Probability area · {hazard.ProbabilitySiteCount} site{(hazard.ProbabilitySiteCount == 1 ? "" : "s")}",
                    HazardColor(hazard.Name))))
            .ToArray();
        var hatchBars = withSpc
            .SelectMany(siteType => siteType.Spc!.Hazards
                .Where(hazard => hazard.Status is not "unavailable" && hazard.SignificantHatchSiteCount > 0)
                .Select(hazard => new ForecastChartBar(
                    $"{siteType.SiteType} · {hazard.Name}",
                    hazard.SignificantHatchSiteCount,
                    $"{hazard.SignificantHatchSiteCount} site{(hazard.SignificantHatchSiteCount == 1 ? "" : "s")}",
                    HazardColor(hazard.Name))))
            .ToArray();
        var unavailableWarning = withSpc.Any(siteType =>
        {
            var spc = siteType.Spc!;
            return spc.Status is "partial" or "unavailable"
                || spc.CategoricalStatus is "partial" or "unavailable"
                || spc.Hazards.Any(hazard => hazard.Status is "partial" or "unavailable");
        })
            ? "<p style=\"color:#9a3412;\">Some SPC data is unavailable; missing bars must not be interpreted as zero risk.</p>"
            : "";
        var categoryEmptyMessage = categoricalAvailable
            ? "No selected site coordinates intersected a categorical risk area in the available feed data."
            : "SPC categorical feeds are unavailable for the selected site types.";
        var hazardEmptyMessage = hazardFeedsAvailable
            ? "No selected site coordinates intersected a published area in the available feed data."
            : "SPC probability and significant-area feeds are unavailable for the selected site types.";
        var significantTitle = dayIndex < 3
            ? "SPC significant-event hatch matches by selected site type"
            : "SPC significant-probability area matches by selected site type";
        var significantDescription = dayIndex < 3
            ? "Day 1–2 hatching marks at least a 10% probability within 25 miles for EF2+ tornadoes, hail at least 2 inches, or wind gusts at least 74 mph."
            : "Day 3 uses the combined significant-probability / conditional-intensity product, not separate tornado, hail, and wind outlooks.";

        return $"""
            <section style="margin-top:14px;padding:12px;border:1px solid #dfe5ec;border-radius:4px;">
              <h4 style="margin:0;color:#243447;">SPC site matches by selected type · Day {dayIndex}</h4>
              <p style="font-size:11px;color:#667085;">Feed status: {statuses}. Matches are at authorized site coordinates, not facility-specific odds.</p>
              {unavailableWarning}
              {ForecastBarChart(
                  "SPC categorical risk areas by selected site type",
                  "Authorized coordinates inside an SPC categorical risk area.",
                  categoryBars,
                  categoryEmptyMessage)}
              {ForecastBarChart(
                  "SPC highest published probability by selected site type",
                  "Highest published probability area intersecting a site's coordinate; site counts are shown beside it.",
                  probabilityBars,
                  hazardEmptyMessage,
                  scaleMaximum: 100)}
              {ForecastBarChart(
                  significantTitle,
                  significantDescription,
                  hatchBars,
                  hazardEmptyMessage)}
            </section>
            """;
    }

    private static string ForecastSpcHtml(ForecastSpcReportData? spc)
    {
        if (spc is null)
        {
            return """
                <section style="margin-top:18px;padding:12px;border:1px solid #dfe5ec;border-radius:4px;">
                  <h3 style="margin:0;color:#2980b9;">SPC severe outlook</h3>
                  <p>This forecast date is outside SPC Days 1–3; broader outlook products remain national context.</p>
                </section>
                """;
        }

        var categoryBars = spc.Categorical
            .Where(category => category.Category != "None")
            .SelectMany(category => category.ByPriority
                .Where(priority => priority.Count > 0)
                .Select(priority => new ForecastChartBar(
                    $"{priority.Priority} · {category.Category}",
                    priority.Count,
                    $"{priority.Count} site{(priority.Count == 1 ? "" : "s")}",
                    CategoryColor(category.Category))))
            .ToArray();
        var probabilityBars = spc.Hazards
            .Where(hazard => hazard.Status is not "unavailable")
            .SelectMany(hazard => hazard.ByPriority
                .Where(priority => priority.MaximumProbability.HasValue || priority.ProbabilitySiteCount > 0)
                .Select(priority => new ForecastChartBar(
                    $"{priority.Priority} · {hazard.Name}",
                    priority.MaximumProbability,
                    priority.MaximumProbability.HasValue
                        ? $"{FormatPercent(priority.MaximumProbability)} · {priority.ProbabilitySiteCount} site{(priority.ProbabilitySiteCount == 1 ? "" : "s")}"
                        : $"Probability area · {priority.ProbabilitySiteCount} site{(priority.ProbabilitySiteCount == 1 ? "" : "s")}",
                    HazardColor(hazard.Name))))
            .ToArray();
        var hatchBars = spc.Hazards
            .Where(hazard => hazard.Status is not "unavailable")
            .SelectMany(hazard => hazard.ByPriority
                .Where(priority => priority.SignificantHatchSiteCount > 0)
                .Select(priority => new ForecastChartBar(
                    $"{priority.Priority} · {hazard.Name}",
                    priority.SignificantHatchSiteCount,
                    $"{priority.SignificantHatchSiteCount} site{(priority.SignificantHatchSiteCount == 1 ? "" : "s")}",
                    HazardColor(hazard.Name))))
            .ToArray();
        var hazardStatuses = string.Join("; ", spc.Hazards.Select(hazard =>
            $"{Encode(hazard.Name)}: {Encode(StatusLabel(hazard.Status))}"));
        var categoryChart = spc.CategoricalStatus is "unavailable"
            ? "<p>The SPC categorical feed is unavailable; no category chart is shown.</p>"
            : ForecastBarChart(
                "SPC categorical risk areas by priority",
                "Monitored coordinates inside the highest SPC categorical risk area for that site.",
                categoryBars,
                "No monitored coordinates intersected a categorical risk area.");
        var probabilityChart = ForecastBarChart(
            "SPC published probability by priority",
            "The bar is the highest published probability area intersecting a site's coordinate; site counts are shown beside it.",
            probabilityBars,
            "No monitored coordinates intersected a published probability area.",
            scaleMaximum: 100);
        var significantTitle = spc.DayIndex < 3
            ? "SPC significant-event hatch matches by priority"
            : "SPC significant-probability area matches by priority";
        var significantDescription = spc.DayIndex < 3
            ? "Day 1–2 hatching marks at least a 10% probability within 25 miles for EF2+ tornadoes, hail at least 2 inches, or wind gusts at least 74 mph."
            : "Day 3 uses the combined significant-probability / conditional-intensity product, not separate tornado, hail, and wind outlooks.";
        var hatchChart = ForecastBarChart(
            significantTitle,
            significantDescription,
            hatchBars,
            "No monitored coordinates intersected a published significant-risk area.");
        var unavailableWarning = spc.Status is "partial" or "unavailable"
            ? "<p style=\"color:#9a3412;\">Some SPC data is unavailable; missing bars must not be interpreted as zero risk.</p>"
            : "";
        var significantText = spc.DayIndex < 3
            ? "Day 1–2 hatching indicates at least a 10% probability within 25 miles of a significant event: an EF2+ tornado, hail at least 2 inches, or wind gusts at least 74 mph."
            : "Day 3 uses a combined significant-probability / conditional-intensity product, not separate tornado, hail, or wind outlooks.";

        return $"""
            <section style="margin-top:18px;padding:12px;border:1px solid #dfe5ec;border-radius:4px;">
              <h3 style="margin:0;color:#2980b9;">SPC severe outlook · Day {spc.DayIndex}</h3>
              <p style="margin:5px 0;font-size:12px;">Feed status: {Encode(StatusLabel(spc.Status))}. {hazardStatuses}</p>
              {unavailableWarning}
              <p style="font-size:11px;color:#667085;">
                Point-in-polygon matches use {spc.CoordinateSiteCount} monitored site coordinates. SPC probabilities are the
                chance of a hazard within 25 miles of a point, not facility-specific odds. {Encode(significantText)}
                Site counts are not event probabilities for the facility.
              </p>
              {categoryChart}
              {probabilityChart}
              {hatchChart}
            </section>
            """;
    }

    private static string ForecastBarChart(
        string title,
        string description,
        IReadOnlyList<ForecastChartBar> rows,
        string emptyMessage,
        double? scaleMaximum = null)
    {
        if (rows.Count == 0)
        {
            return $"""
                <section style="margin:14px 0;padding:12px;border:1px solid #dfe5ec;border-radius:4px;">
                  <h4 style="margin:0;color:#243447;">{Encode(title)}</h4>
                  <p style="margin:5px 0;color:#667085;font-size:11px;">{Encode(description)}</p>
                  <p style="margin:8px 0 0;color:#667085;font-size:12px;">{Encode(emptyMessage)}</p>
                </section>
                """;
        }
        var maximum = Math.Max(
            1,
            scaleMaximum ?? rows.Where(row => row.Value.HasValue).Select(row => row.Value!.Value).DefaultIfEmpty().Max());
        var lines = string.Concat(rows.Select(row =>
        {
            var width = row.Value is { } value
                ? Math.Clamp((int)Math.Round(value * 100.0 / maximum), 0, 100)
                : 0;
            return $"""
                <tr>
                  <td style="width:170px;padding:5px 8px 5px 0;font-size:11px;">{Encode(row.Label)}</td>
                  <td style="padding:5px 4px;">
                    <table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;border-collapse:collapse;">
                      <tr><td width="{width}%" bgcolor="{Encode(row.Color)}" style="height:12px;font-size:1px;line-height:1px;">&nbsp;</td>
                      <td width="{100 - width}%" bgcolor="#edf1f5" style="height:12px;font-size:1px;line-height:1px;">&nbsp;</td></tr>
                    </table>
                  </td>
                  <td style="width:150px;padding:5px 0 5px 8px;font-size:11px;text-align:right;">{Encode(row.Display)}</td>
                </tr>
                """;
        }));
        return $"""
            <section style="margin:14px 0;padding:12px;border:1px solid #dfe5ec;border-radius:4px;">
              <h4 style="margin:0;color:#243447;">{Encode(title)}</h4>
              <p style="margin:5px 0;color:#667085;font-size:11px;">{Encode(description)}</p>
              <table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;border-collapse:collapse;">{lines}</table>
            </section>
            """;
    }

    private static string ForecastMetric(string label, string value) =>
        $"""<td style="padding:9px;border:1px solid #dfe5ec;background:#f8fafc;vertical-align:top;"><span style="display:block;font-size:10px;color:#667085;">{Encode(label)}</span><b style="display:block;margin-top:3px;font-size:16px;color:#172b4d;">{Encode(value)}</b></td>""";

    private static string FormatPercent(double? value) =>
        value is { } number ? $"{number.ToString("0.#", CultureInfo.InvariantCulture)}%" : "—";

    private static string StatusLabel(string status) => status switch
    {
        "current" => "current",
        "empty" => "no risk area returned",
        "stale" => "stale last-good data",
        "partial" => "partially available",
        _ => "unavailable",
    };

    private static string PriorityColor(string priority) => priority switch
    {
        "P1" => "#c62828",
        "P2" => "#e66a16",
        "P3" => "#b28a00",
        "P4" => "#338a48",
        "P5" => "#26869b",
        _ => "#667085",
    };

    private static string SiteTypeColor(int index) => SiteTypeColors[index % SiteTypeColors.Length];

    private static string CategoryColor(string category) => category switch
    {
        "HIGH" => "#c026d3",
        "MDT" => "#dc2626",
        "ENH" => "#ea7b0c",
        "SLGT" => "#d1a800",
        "MRGL" => "#39924f",
        "TSTM" => "#85bf85",
        _ => "#667085",
    };

    private static string HazardColor(string hazard) => hazard switch
    {
        "Tornado" => "#b91c1c",
        "Hail" => "#6d28d9",
        "Wind" => "#0369a1",
        _ => "#334155",
    };

    private sealed record ForecastChartBar(string Label, double? Value, string Display, string Color);
}
