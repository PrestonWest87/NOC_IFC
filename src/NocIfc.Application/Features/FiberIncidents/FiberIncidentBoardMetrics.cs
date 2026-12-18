using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Domain.FiberIncidents;

namespace NocIfc.Application.Features.FiberIncidents;

public sealed record FiberIncidentBoardTotals(
    int ActiveIncidentCount,
    int UniqueActiveSpanCount,
    double? TotalUniqueSpanLengthM,
    bool LengthMeasurementsComplete,
    int AssignedCrewCount,
    int DispatchedCrewCount,
    int IncompleteCrewCount,
    int DeployedCrewCount,
    IReadOnlyList<FiberIncidentCrewBreakdown> CrewBreakdown);

public sealed record FiberIncidentBoardIncident(
    FiberIncident Incident,
    double AgeMinutes,
    int AssignedCrewCount,
    int DispatchedCrewCount,
    int IncompleteCrewCount,
    int DeployedCrewCount,
    IReadOnlyList<FiberIncidentCrewBreakdown> CrewBreakdown,
    double? TotalMeasuredLengthM,
    double? RestoredMeasuredLengthM,
    double? RestorationPercent,
    bool LengthMeasurementsComplete);

public sealed record FiberIncidentCrewBreakdown(
    string CompanyName,
    string CrewTypeName,
    int AssignedCount,
    int DispatchedCount,
    int DeployedCount,
    int IncompleteCount);

public sealed record FiberIncidentSpanOverlay(
    int IncidentId,
    int SectionId,
    string GisSpanId,
    string Name,
    string RestorationState,
    double? MeasuredLengthM,
    string GeometryGeoJson);

public sealed record FiberIncidentBoardView(
    FiberIncidentBoardTotals Totals,
    IReadOnlyList<FiberIncidentBoardIncident> Incidents,
    IReadOnlyList<FiberIncidentSpanOverlay> SpanOverlays,
    IReadOnlyList<FiberNetworkLinkStatus> GisLinks);

public static class FiberIncidentBoardMetrics
{
    public static FiberIncidentBoardView Build(
        IReadOnlyList<FiberIncidentBoardRecord> records,
        DateTime nowUtc,
        IReadOnlyList<FiberNetworkLinkStatus> gisLinks)
    {
        var active = records.Where(record => string.Equals(record.Incident.Status, "ACTIVE", StringComparison.OrdinalIgnoreCase)).ToArray();
        var incidents = active.Select(record => Summarize(record, nowUtc)).ToArray();
        var spanGroups = active.SelectMany(record => record.Sections)
            .GroupBy(section => section.GisSpanId, StringComparer.Ordinal)
            .ToArray();
        var complete = spanGroups.Length > 0;
        var knownLength = 0d;
        var hasKnownLength = false;
        var overflowed = false;
        foreach (var group in spanGroups)
        {
            var measurements = group.Select(section => section.MeasuredLengthM).ToArray();
            if (measurements.Any(length => !IsKnownLength(length))) complete = false;
            var distinct = measurements.Where(IsKnownLength).Select(length => length!.Value).Distinct().ToArray();
            if (distinct.Length > 1)
            {
                complete = false;
                continue;
            }
            if (distinct.Length == 0) continue;
            knownLength += distinct[0];
            hasKnownLength = true;
            if (!double.IsFinite(knownLength))
            {
                overflowed = true;
                complete = false;
                break;
            }
        }

        var totals = new FiberIncidentBoardTotals(
            active.Length,
            spanGroups.Length,
            hasKnownLength && !overflowed ? knownLength : null,
            complete,
            incidents.Sum(item => item.AssignedCrewCount),
            incidents.Sum(item => item.DispatchedCrewCount),
            incidents.Sum(item => item.IncompleteCrewCount),
            incidents.Sum(item => item.DeployedCrewCount),
            CombineCrewBreakdowns(incidents.SelectMany(item => item.CrewBreakdown)));
        var overlays = active.SelectMany(record => record.Sections.Select(section => new FiberIncidentSpanOverlay(
            record.Incident.Id,
            section.Id,
            section.GisSpanId,
            section.Name,
            section.RestorationState,
            IsKnownLength(section.MeasuredLengthM) ? section.MeasuredLengthM : null,
            section.GeometryGeoJson))).ToArray();
        return new FiberIncidentBoardView(totals, incidents, overlays, gisLinks);
    }

    private static FiberIncidentBoardIncident Summarize(FiberIncidentBoardRecord record, DateTime nowUtc)
    {
        var crewBreakdown = BuildCrewBreakdown(record);
        var groupAssigned = record.CrewGroups.Sum(group => group.CrewCount);
        var groupDispatched = record.CrewGroups.Where(group => group.DispatchedAtUtc is not null).Sum(group => group.CrewCount);
        var groupDeployed = record.CrewGroups
            .Where(group => group.DispatchedAtUtc is not null
                && group.WorkCompletedAtUtc is null
                && group.ReleasedAtUtc is null)
            .Sum(group => group.CrewCount);
        var groupIncomplete = record.CrewGroups
            .Where(group => group.WorkCompletedAtUtc is null && group.ReleasedAtUtc is null)
            .Sum(group => group.CrewCount);
        var totalLength = SumKnown(record.Sections.Select(section => section.MeasuredLengthM));
        var restored = record.Sections.Where(section => section.RestorationState == "RESTORED").ToArray();
        var restoredLength = SumKnown(restored.Select(section => section.MeasuredLengthM));
        var complete = record.Sections.Count > 0
            && record.Sections.All(section => IsKnownLength(section.MeasuredLengthM))
            && totalLength is not null;
        double? restorationPercent = complete && totalLength > 0
            ? (restoredLength ?? 0) / totalLength.Value * 100
            : null;
        return new FiberIncidentBoardIncident(
            record.Incident,
            Math.Max(0, (nowUtc - record.Incident.StartedAtUtc).TotalMinutes),
            groupAssigned,
            groupDispatched,
            groupIncomplete,
            groupDeployed,
            crewBreakdown,
            totalLength,
            restoredLength,
            restorationPercent,
            complete);
    }

    private static IReadOnlyList<FiberIncidentCrewBreakdown> BuildCrewBreakdown(FiberIncidentBoardRecord record)
    {
        var values = new List<(string Company, string Type, int Assigned, int Dispatched, int Deployed, int Incomplete)>();
        values.AddRange(record.CrewGroups.Select(group => (
            group.CompanyName,
            group.CrewTypeName,
            group.CrewCount,
            group.DispatchedAtUtc is null ? 0 : group.CrewCount,
            group.DispatchedAtUtc is not null
                && group.WorkCompletedAtUtc is null
                && group.ReleasedAtUtc is null ? group.CrewCount : 0,
            group.WorkCompletedAtUtc is null && group.ReleasedAtUtc is null ? group.CrewCount : 0)));

        return CombineCrewBreakdowns(values.Select(value => new FiberIncidentCrewBreakdown(
            value.Company, value.Type, value.Assigned, value.Dispatched, value.Deployed, value.Incomplete)));
    }

    private static IReadOnlyList<FiberIncidentCrewBreakdown> CombineCrewBreakdowns(
        IEnumerable<FiberIncidentCrewBreakdown> entries) =>
        entries.GroupBy(entry => (entry.CompanyName, entry.CrewTypeName))
            .Select(group => new FiberIncidentCrewBreakdown(
                group.Key.CompanyName,
                group.Key.CrewTypeName,
                group.Sum(entry => entry.AssignedCount),
                group.Sum(entry => entry.DispatchedCount),
                group.Sum(entry => entry.DeployedCount),
                group.Sum(entry => entry.IncompleteCount)))
            .OrderBy(entry => entry.CompanyName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(entry => entry.CrewTypeName, StringComparer.OrdinalIgnoreCase)
            .ToArray();

    private static double? SumKnown(IEnumerable<double?> lengths)
    {
        var values = lengths.Where(IsKnownLength).Select(length => length!.Value).ToArray();
        if (values.Length == 0) return null;
        var sum = values.Sum();
        return double.IsFinite(sum) ? sum : null;
    }

    private static bool IsKnownLength(double? length) => length is { } value && double.IsFinite(value) && value > 0;
}
