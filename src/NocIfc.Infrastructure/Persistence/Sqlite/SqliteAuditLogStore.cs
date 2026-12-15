using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteAuditLogStore(SqliteConnectionFactory connections) : IAuditLogStore
{
    private static readonly JsonSerializerOptions AuditJson = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    public async Task RecordPageViewAsync(int actorUserId, AuditPageView view, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO account_audit_events (actor_user_id, subject_user_id, event_type, event_detail, created_at)
            VALUES ($actor_id, NULL, 'page_viewed', $detail, $created_at)
            """;
        command.Parameters.AddWithValue("$actor_id", actorUserId);
        command.Parameters.AddWithValue("$detail", JsonSerializer.Serialize(view, AuditJson));
        command.Parameters.AddWithValue("$created_at", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<AuditLogPage> GetPageAsync(int? beforeId, int pageSize, AuditLogFilter filter, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"""
            SELECT e.id, e.actor_user_id, actor.username, actor.full_name,
                   e.subject_user_id, subject.username, subject.full_name,
                   e.event_type, e.event_detail, e.created_at
            FROM account_audit_events AS e
            LEFT JOIN users AS actor ON actor.id = e.actor_user_id
            LEFT JOIN users AS subject ON subject.id = e.subject_user_id
            WHERE ($before_id IS NULL OR e.id < $before_id)
              AND ($actor_id IS NULL OR e.actor_user_id = $actor_id)
              {CategoryCondition(command, filter.Categories)}
            ORDER BY e.id DESC
            LIMIT $take
            """;
        command.Parameters.AddWithValue("$before_id", (object?)beforeId ?? DBNull.Value);
        command.Parameters.AddWithValue("$actor_id", (object?)filter.ActorUserId ?? DBNull.Value);
        command.Parameters.AddWithValue("$take", pageSize + 1);

        var events = new List<AuditLogEntry>(pageSize + 1);
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                events.Add(new AuditLogEntry(
                    reader.GetInt32(0),
                    ReadNullableInt32(reader, 1),
                    ReadString(reader, 2),
                    ReadString(reader, 3),
                    ReadNullableInt32(reader, 4),
                    ReadString(reader, 5),
                    ReadString(reader, 6),
                    reader.GetString(7),
                    reader.GetString(8),
                    DateTime.Parse(reader.GetString(9), CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal)));
            }
        }

        var hasMore = events.Count > pageSize;
        var page = events.Take(pageSize).ToArray();
        return new AuditLogPage(page, hasMore ? page[^1].Id : null);
    }

    /// <summary>
    /// "AND (...)" matching any selected category, with prefixes bound as parameters; instr() avoids LIKE treating "_" as
    /// a wildcard. Account matches types outside every other category.
    /// </summary>
    private static string CategoryCondition(SqliteCommand command, IReadOnlyCollection<string> categories)
    {
        if (categories.Count == 0)
        {
            return "";
        }
        var index = 0;
        string Matches(IEnumerable<string> prefixes) => "(" + string.Join(" OR ", prefixes.Select(prefix =>
        {
            var name = $"$prefix{index++}";
            command.Parameters.AddWithValue(name, prefix);
            return $"instr(e.event_type, {name}) = 1";
        })) + ")";
        var parts = categories.Distinct().Select(category => category == AuditLogFilter.AccountCategory
            ? $"NOT {Matches(AuditLogFilter.CategoryPrefixes.Values.SelectMany(prefixes => prefixes))}"
            : Matches(AuditLogFilter.CategoryPrefixes[category]));
        return $"AND ({string.Join(" OR ", parts)})";
    }

    private static int? ReadNullableInt32(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetInt32(ordinal);

    private static string? ReadString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);
}
