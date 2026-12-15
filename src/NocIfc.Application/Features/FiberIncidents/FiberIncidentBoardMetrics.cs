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
    int DeployedAeccCrewCount,
    int DeployedContractorCrewCount);

public sealed record FiberIncidentBoardIncident(
    FiberIncident Incident,
    double AgeMinutes,
    int AssignedCrewCount,
    int DispatchedCrewCount,
    int IncompleteCrewCount,
    int DeployedAeccCrewCount,
    int DeployedContractorCrewCount,
    double? TotalMeasuredLengthM,
    double? RestoredMeasuredLengthM,
    double? RestorationPercent,
    bool LengthMeasurementsComplete);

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
            incidents.Sum(item => item.DeployedAeccCrewCount),
            incidents.Sum(item => item.DeployedContractorCrewCount));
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
        var crews = record.Crews;
        var deployed = crews.Where(crew => crew.DispatchedAtUtc is not null && crew.WorkCompletedAtUtc is null).ToArray();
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
            crews.Count,
            crews.Count(crew => crew.DispatchedAtUtc is not null),
            crews.Count(crew => crew.WorkCompletedAtUtc is null),
            deployed.Count(crew => string.Equals(crew.CrewType, "AECC", StringComparison.OrdinalIgnoreCase)),
            deployed.Count(crew => string.Equals(crew.CrewType, "CONTRACTOR", StringComparison.OrdinalIgnoreCase)),
            totalLength,
            restoredLength,
            restorationPercent,
            complete);
    }

    private static double? SumKnown(IEnumerable<double?> lengths)
    {
        var values = lengths.Where(IsKnownLength).Select(length => length!.Value).ToArray();
        if (values.Length == 0) return null;
        var sum = values.Sum();
        return double.IsFinite(sum) ? sum : null;
    }

    private static bool IsKnownLength(double? length) => length is { } value && double.IsFinite(value) && value > 0;
}
