namespace NocIfc.Application.Abstractions.Reporting;

/// <summary>
/// Which correlating sources a brief may read, from the requesting user's access. <paramref name="SiteTypes"/> null means
/// every site type; <paramref name="ShiftLogRoles"/> null means every logbook role.
/// </summary>
public sealed record InfrastructureContextScope(
    bool Alerts, bool FiberIncidents, bool Weather, bool OperationalEmails, IReadOnlySet<string>? SiteTypes,
    bool ShiftLogs = false, IReadOnlySet<string>? ShiftLogRoles = null);

/// <summary>SolarWinds alerts at one site in one event category that were open during the window.</summary>
public sealed record InfrastructureAlertGroup(
    string Site, string SiteType, string? SitePriority, string Category, string DeviceTypes,
    int Alerts, int Unresolved, DateTime FirstReceivedUtc, DateTime LastReceivedUtc, DateTime? LastResolvedUtc);

public sealed record InfrastructureFiberIncident(int Id, string Status, DateTime StartedUtc, DateTime? ClosedUtc, string ALocation, string ZLocation, string? ClosureReason);

public sealed record InfrastructureWeatherAlert(string Type, string Severity, string Title, string? Location, string? Coverage, DateTime? StartUtc, DateTime? EndUtc);

/// <summary>A sent Operational Email; <paramref name="Fields"/> are the composer's text values by field key.</summary>
public sealed record InfrastructureOperationalEmail(int Id, string TemplateKey, DateTime SentUtc, string Subject, IReadOnlyDictionary<string, string> Fields);

/// <summary>An analyst's shift log entry, used only to corroborate the system records.</summary>
public sealed record InfrastructureShiftLog(int Id, string Analyst, string Role, string Period, DateTime CreatedUtc, string Content);

/// <summary>A site flagged under maintenance now (the flag has no history).</summary>
public sealed record InfrastructureMaintenanceSite(string Site, string SiteType, string? Reason, DateTime? EtrUtc);

/// <summary>Events that overlap a stability window; a list is empty when nothing overlapped or the scope excludes it.</summary>
public sealed record InfrastructureContext(
    int AlertTotal,
    IReadOnlyList<InfrastructureAlertGroup> AlertGroups,
    IReadOnlyList<InfrastructureFiberIncident> FiberIncidents,
    IReadOnlyList<InfrastructureWeatherAlert> Weather,
    IReadOnlyList<InfrastructureMaintenanceSite> Maintenance,
    IReadOnlyList<InfrastructureOperationalEmail> OperationalEmails,
    IReadOnlyList<InfrastructureShiftLog> ShiftLogs);

/// <summary>Read-only view of AIOps RCA, Fiber Incident Console, NWS weather, Operational Email, and Shift Logbook records for the infrastructure brief.</summary>
public interface IInfrastructureContextStore
{
    // shortcut: Operational Emails are found by send time, up to this many days before the window; the model reads each notice's own start/end text to decide overlap. Parse the composer timestamps if notices go out further ahead.
    const int OperationalEmailLookbackDays = 14;

    Task<InfrastructureContext> GetAsync(DateTime fromUtc, DateTime toUtc, InfrastructureContextScope scope, CancellationToken cancellationToken);
}
