using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using NocIfc.Application.Abstractions.Identity;

namespace NocIfc.Api.Contracts;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class AuditPageVisitRequest
{
    [JsonPropertyName("page"), Required, StringLength(80, MinimumLength = 1)] public string? Page { get; init; }
    [JsonPropertyName("route"), Required, StringLength(128, MinimumLength = 1)] public string? Route { get; init; }
    [JsonPropertyName("tab_id"), StringLength(64)] public string? TabId { get; init; }
    [JsonPropertyName("tab_label"), StringLength(80)] public string? TabLabel { get; init; }
    [JsonPropertyName("tab_permission"), StringLength(128)] public string? TabPermission { get; init; }

    public AuditPageView ToInput() => new(Page ?? "", Route ?? "", TabId, TabLabel, TabPermission);
}

public sealed record AuditLogEventResponse(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("actor_user_id")] int? ActorUserId,
    [property: JsonPropertyName("actor_username")] string? ActorUsername,
    [property: JsonPropertyName("actor_full_name")] string? ActorFullName,
    [property: JsonPropertyName("subject_user_id")] int? SubjectUserId,
    [property: JsonPropertyName("subject_username")] string? SubjectUsername,
    [property: JsonPropertyName("subject_full_name")] string? SubjectFullName,
    [property: JsonPropertyName("event_type")] string EventType,
    [property: JsonPropertyName("event_detail")] string EventDetail,
    [property: JsonPropertyName("created_at")] DateTime CreatedAt)
{
    public static AuditLogEventResponse From(AuditLogEntry entry) => new(
        entry.Id, entry.ActorUserId, entry.ActorUsername, entry.ActorFullName,
        entry.SubjectUserId, entry.SubjectUsername, entry.SubjectFullName,
        entry.EventType, entry.EventDetail, entry.CreatedAtUtc);
}

public sealed record AuditLogPageResponse(
    [property: JsonPropertyName("events")] IReadOnlyList<AuditLogEventResponse> Events,
    [property: JsonPropertyName("next_before_id")] int? NextBeforeId)
{
    public static AuditLogPageResponse From(AuditLogPage page) =>
        new(page.Events.Select(AuditLogEventResponse.From).ToArray(), page.NextBeforeId);
}
