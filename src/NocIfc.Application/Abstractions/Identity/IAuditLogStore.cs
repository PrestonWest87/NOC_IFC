namespace NocIfc.Application.Abstractions.Identity;

public sealed record AuditPageView(
    string Page,
    string Route,
    string? TabId,
    string? TabLabel,
    string? TabPermission);

public sealed record AuditLogEntry(
    int Id,
    int? ActorUserId,
    string? ActorUsername,
    string? ActorFullName,
    int? SubjectUserId,
    string? SubjectUsername,
    string? SubjectFullName,
    string EventType,
    string EventDetail,
    DateTime CreatedAtUtc);

public sealed record AuditLogPage(IReadOnlyList<AuditLogEntry> Events, int? NextBeforeId);

/// <summary>
/// Event-type prefixes per category; <see cref="AccountCategory"/> holds every type no other category claims, so a new
/// event type is never hidden by the filter.
/// </summary>
public sealed record AuditLogFilter(IReadOnlyCollection<string> Categories, int? ActorUserId)
{
    public const string AccountCategory = "account";

    public static readonly IReadOnlyDictionary<string, string[]> CategoryPrefixes = new Dictionary<string, string[]>
    {
        ["page_views"] = ["page_viewed"],
        ["email"] = ["operational_email_"],
        ["resources"] = ["resource_"],
        ["settings"] = ["scheduler_", "operational_settings_", "operational_integration_", "settings_", "facility_", "asset_",
            "fiber_email_contacts", "onpage_email_contacts", "network_order_circuits"],
    };

    public static readonly AuditLogFilter All = new([], null);
}

public interface IAuditLogStore
{
    Task RecordPageViewAsync(int actorUserId, AuditPageView view, CancellationToken cancellationToken);
    /// <summary>Newest first; an empty <see cref="AuditLogFilter.Categories"/> means every category.</summary>
    Task<AuditLogPage> GetPageAsync(int? beforeId, int pageSize, AuditLogFilter filter, CancellationToken cancellationToken);
}
