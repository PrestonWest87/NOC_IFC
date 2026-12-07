using NocIfc.Application.Features.Settings;
using NocIfc.Application.Abstractions.AIOps;

namespace NocIfc.Application.Features.AIOps;

public sealed class MaintenanceExpiryCommands(IMaintenanceExpiryStore maintenance)
{

    public Task<IReadOnlyList<string>> ExecuteAsync(CancellationToken cancellationToken)
    {
        var nowUtc = DateTime.UtcNow;
        var todayCentral = DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(nowUtc, SchedulerScheduleClock.CentralTimeZone));
        return maintenance.ClearExpiredAsync(todayCentral, nowUtc, cancellationToken);
    }
}
