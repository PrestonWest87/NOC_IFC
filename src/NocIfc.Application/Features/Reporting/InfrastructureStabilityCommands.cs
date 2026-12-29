using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Reporting;

namespace NocIfc.Application.Features.Reporting;

/// <summary>Averages of a set of samples; a detail is null when no sample in the set has it.</summary>
public sealed record InfrastructureStabilityValues(double Availability, double? ResponseTimeMs, double? PacketLoss, double? PercentDown);

public sealed record InfrastructureStabilityDay(DateOnly Day, InfrastructureStabilityValues Values);

/// <summary>
/// A metric's averages over the 24 hours ending at its newest sample (each hour weighted equally, an hour being the average
/// of its devices), its daily averages, how many devices reported in those 24 hours, and the devices below 100% there, lowest first.
/// </summary>
public sealed record InfrastructureStabilityMetric(
    string Id,
    InfrastructureStabilityValues Current,
    DateTime LatestUtc,
    IReadOnlyList<InfrastructureStabilityDay> Daily,
    int Devices = 0,
    IReadOnlyList<InfrastructureStabilityDeviceSummary>? Lowest = null);

public sealed record InfrastructureStabilityImport(int Samples, int Devices, IReadOnlyList<string> Metrics);

/// <summary>Imports the SolarWinds stability export and summarizes the stored hourly samples for the Infrastructure tab.</summary>
public sealed class InfrastructureStabilityCommands(IInfrastructureStabilityStore store)
{
    public const int HistoryDays = 30;
    /// <summary>Samples older than this are deleted on each import; only <see cref="HistoryDays"/> are shown.</summary>
    public const int RetentionDays = 90;
    public const int MaxLowestDevices = 10;

    // shortcut: assumes the SolarWinds server writes report timestamps in Central time; add a setting if it does not.
    public async Task<InfrastructureStabilityImport> ImportAsync(Stream workbook, DateTime nowUtc, CancellationToken cancellationToken)
    {
        var samples = InfrastructureStabilityWorkbook.Parse(workbook, SchedulerScheduleClock.CentralTimeZone);
        await store.UpsertAsync(samples, nowUtc.AddDays(-RetentionDays), cancellationToken);
        return new InfrastructureStabilityImport(
            samples.Count,
            samples.Select(sample => (sample.Metric, sample.Node, sample.Interface)).Distinct().Count(),
            samples.Select(sample => sample.Metric).Distinct().ToArray());
    }

    /// <summary>Metrics with samples in the last <see cref="HistoryDays"/> Central calendar days, in catalog order.</summary>
    public async Task<IReadOnlyList<InfrastructureStabilityMetric>> GetAsync(DateTime nowUtc, CancellationToken cancellationToken)
    {
        var zone = SchedulerScheduleClock.CentralTimeZone;
        var firstDay = DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(nowUtc, zone)).AddDays(-(HistoryDays - 1));
        var samples = (await store.GetHourlyAveragesSinceAsync(nowUtc.AddDays(-(HistoryDays + 1)), cancellationToken))
            .Select(sample => (sample, Day: DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(sample.SampledAtUtc, zone))))
            .Where(item => item.Day >= firstDay)
            .ToArray();

        var metrics = new List<InfrastructureStabilityMetric>();
        foreach (var metric in InfrastructureStabilityWorkbook.Metrics)
        {
            var items = samples.Where(item => item.sample.Metric == metric.Id).ToArray();
            if (items.Length == 0) continue;
            var latest = items.Max(item => item.sample.SampledAtUtc);
            var current = Average(items.Where(item => item.sample.SampledAtUtc > latest.AddHours(-24)).Select(item => item.sample));
            var daily = items.GroupBy(item => item.Day).OrderBy(group => group.Key)
                .Select(group => new InfrastructureStabilityDay(group.Key, Average(group.Select(item => item.sample))))
                .ToArray();
            var devices = await store.GetDevicesAsync(metric.Id, latest.AddHours(-24), latest, cancellationToken);
            metrics.Add(new InfrastructureStabilityMetric(metric.Id, current, latest, daily, devices.Count,
                devices.Where(device => device.Availability < 100).Take(MaxLowestDevices).ToArray()));
        }
        return metrics;
    }

    // Average over double? skips nulls and is null when every value is null.
    private static InfrastructureStabilityValues Average(IEnumerable<InfrastructureStabilitySample> samples)
    {
        var list = samples.ToArray();
        return new InfrastructureStabilityValues(
            list.Average(sample => sample.Availability),
            list.Average(sample => sample.ResponseTimeMs),
            list.Average(sample => sample.PacketLoss),
            list.Average(sample => sample.PercentDown));
    }
}
