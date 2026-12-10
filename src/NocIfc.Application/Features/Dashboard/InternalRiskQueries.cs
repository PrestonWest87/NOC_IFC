using NocIfc.Application.Abstractions.Dashboard;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Dashboard;

namespace NocIfc.Application.Features.Dashboard;

public sealed class InternalRiskQueries(IInternalRiskStore snapshots, SchedulerSettingsCommands? scheduler = null)
{
    public async Task<InternalRiskSnapshotEntry?> GetLatestAsync(CancellationToken cancellationToken)
    {
        var snapshot = await snapshots.GetLatestAsync(cancellationToken);
        if (snapshot?.Assessment is not { } assessment) return snapshot;
        if (snapshot.Timestamp is null || assessment.Score is null || assessment.Level is null)
        {
            return snapshot with
            {
                Assessment = assessment with
                {
                    Score = null,
                    Level = null,
                    Status = CisRiskAssessmentStatuses.Unavailable,
                },
            };
        }

        var schedule = SchedulerSettingsCommands.Registry.Single(job => job.Key == "internal_risk").DefaultSchedule;
        if (scheduler is not null)
        {
            schedule = (await scheduler.GetAsync(cancellationToken)).Jobs.Single(job => job.Key == "internal_risk").Schedule;
        }
        var interval = schedule.ScheduleType == "interval"
            ? schedule.Unit switch
            {
                "minutes" when schedule.EveryValue is > 0 => TimeSpan.FromMinutes(schedule.EveryValue.Value),
                "hours" when schedule.EveryValue is > 0 => TimeSpan.FromHours(schedule.EveryValue.Value),
                _ => (TimeSpan?)null,
            }
            : null;
        var staleAfter = schedule.Enabled && interval is { } configured
            ? TimeSpan.FromTicks(checked(configured.Ticks * 2))
            : TimeSpan.FromHours(24);
        if (DateTime.UtcNow - snapshot.Timestamp.Value <= staleAfter) return snapshot;

        return snapshot with
        {
            Assessment = assessment with
            {
                Status = CisRiskAssessmentStatuses.Partial,
                Components = assessment.Components.Select(component => component with
                {
                    Status = CisRiskAssessmentStatuses.Partial,
                }).ToArray(),
                Evidence = assessment.Evidence.Append(new CisRiskEvidence(
                    "snapshot_freshness", "internal_risk", "Internal risk snapshot is stale.", snapshot.Timestamp)).Take(10).ToArray(),
            },
        };
    }

    public Task<IReadOnlyList<InternalRiskHistoryPoint>> GetHistoryAsync(
        int days,
        CancellationToken cancellationToken)
    {
        if (days is < 1 or > 365)
        {
            throw new ArgumentOutOfRangeException(nameof(days), "days must be between 1 and 365.");
        }
        return snapshots.GetHistoryAsync(DateTime.UtcNow.AddDays(-days), cancellationToken);
    }
}
