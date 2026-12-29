using System.Globalization;
using System.Text.RegularExpressions;
using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Features.Reporting;
using NocIfc.Domain.Dashboard;
using NocIfc.Domain.Identity;

namespace NocIfc.Application.Features.Dashboard;

public sealed class DashboardQueries(IOperationalDashboardStore dashboard)
{
    private static readonly string[] InternalBriefFailureMarkers =
    [
        "batch processing failure notice",
        "skeleton report",
        "must not be circulated as a complete risk assessment",
        "asset-level findings that should populate this brief are not available",
        "internal brief generation failed",
        "internal asset correlation failed; no complete brief was saved",
        "no internal asset or recent cve data is available for analysis",
        "ai failed to process batch",
    ];

    private static readonly Regex FailedUpstreamBatch = new(
        @"upstream\s+aiops\s+batch[\s\S]{0,240}failed\s+to\s+process",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public Task<DashboardMetrics> GetMetricsAsync(CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;
        return dashboard.GetMetricsAsync(now.AddDays(-1), now, cancellationToken);
    }

    /// <summary>
    /// Record the current Operational metrics into this hour's history row (the hour keeps its highest values).
    /// The four metrics are rolling counts with short source retention, so their trend can only be kept going forward.
    /// </summary>
    public async Task RecordMetricSampleAsync(CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;
        var metrics = await dashboard.GetMetricsAsync(now.AddDays(-1), now, cancellationToken);
        var hour = new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc);
        await dashboard.RecordMetricSampleAsync(hour, metrics, cancellationToken);
    }

    /// <summary>Hourly metric history for the last <paramref name="hours"/> hours (1-720), oldest first.</summary>
    public Task<IReadOnlyList<DashboardMetricSample>> GetMetricHistoryAsync(int hours, CancellationToken cancellationToken)
    {
        if (hours is < 1 or > 720)
        {
            throw new ArgumentOutOfRangeException(nameof(hours), "hours must be between 1 and 720.");
        }
        return dashboard.GetMetricHistoryAsync(DateTime.UtcNow.AddHours(-hours), cancellationToken);
    }

    public Task<IReadOnlyList<DashboardRegionalHazard>> GetHazardsAsync(
        int limit,
        CancellationToken cancellationToken)
    {
        if (limit is < 1 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(limit), "limit must be between 1 and 100.");
        }
        return dashboard.GetHazardsAsync(DateTime.UtcNow, limit, cancellationToken);
    }

    public Task<IReadOnlyList<DailyThreatScoreEntry>> GetThreatTrendsAsync(
        int days,
        CancellationToken cancellationToken)
    {
        if (days is < 1 or > 90)
        {
            throw new ArgumentOutOfRangeException(nameof(days), "days must be between 1 and 90.");
        }
        return dashboard.GetThreatTrendsAsync(DateTime.UtcNow.AddDays(-days), cancellationToken);
    }

    public async Task<IReadOnlyDictionary<string, object?>> GetBriefsAsync(
        AuthenticatedUser user,
        CancellationToken cancellationToken)
    {
        var snapshot = await dashboard.GetBriefsAsync(cancellationToken);
        if (snapshot is null)
        {
            return new Dictionary<string, object?>();
        }

        var values = new Dictionary<string, object?>(StringComparer.Ordinal);
        Add("tab.dashboards.operational", "rolling_summary", ReportTextSanitizer.StripEmojiIfPresent(snapshot.RollingSummary));
        Add("tab.dashboards.operational", "rolling_summary_time", FormatDate(snapshot.RollingSummaryTime));
        Add("tab.dashboards.global-risk", "global_brief", ReportTextSanitizer.StripEmojiIfPresent(snapshot.GlobalBrief));
        Add("tab.dashboards.global-risk", "global_brief_time", FormatDate(snapshot.GlobalBriefTime));
        var internalBrief = IsInternalRiskBriefFailureNotice(snapshot.InternalBrief) ? null : snapshot.InternalBrief;
        Add("tab.dashboards.internal-risk", "internal_brief", ReportTextSanitizer.StripEmojiIfPresent(internalBrief));
        Add("tab.dashboards.internal-risk", "internal_brief_time", FormatDate(snapshot.InternalBriefTime));
        Add("tab.dashboards.unified-brief", "unified_brief", ReportTextSanitizer.StripEmojiIfPresent(snapshot.UnifiedBrief));
        Add("tab.dashboards.unified-brief", "unified_brief_time", FormatDate(snapshot.UnifiedBriefTime));
        return values;

        void Add(string permission, string key, object? value)
        {
            if (user.Access.Has(permission))
            {
                values[key] = value;
            }
        }
    }

    internal static bool IsInternalRiskBriefFailureNotice(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return true;
        }
        var normalized = content.ToLowerInvariant();
        return InternalBriefFailureMarkers.Any(marker => normalized.Contains(marker, StringComparison.Ordinal))
            || FailedUpstreamBatch.IsMatch(normalized);
    }

    private static string? FormatDate(DateTime? date) =>
        date?.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
}
