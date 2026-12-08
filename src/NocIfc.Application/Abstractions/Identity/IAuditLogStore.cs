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

public interface IAuditLogStore
{
    Task RecordPageViewAsync(int actorUserId, AuditPageView view, CancellationToken cancellationToken);
    Task<AuditLogPage> GetPageAsync(int? beforeId, int pageSize, CancellationToken cancellationToken);
}
