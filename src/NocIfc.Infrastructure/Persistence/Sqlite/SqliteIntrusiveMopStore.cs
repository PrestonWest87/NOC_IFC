using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Reporting;
using NocIfc.Domain.Reporting;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteIntrusiveMopStore(SqliteConnectionFactory connections) : IIntrusiveMopStore
{
    private const string Columns = "id, work_orders, summary, level, mop_date, description, created_by, created_at, source_email_id";

    public async Task<IntrusiveMop> AddAsync(IntrusiveMop mop, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO infrastructure_mops (work_orders, summary, level, mop_date, description, created_by, created_at, source_email_id)
            VALUES ($work_orders, $summary, $level, $mop_date, $description, $created_by, $created_at, $source_email_id)
            RETURNING id
            """;
        command.Parameters.AddWithValue("$work_orders", mop.WorkOrders);
        command.Parameters.AddWithValue("$summary", mop.Summary);
        command.Parameters.AddWithValue("$level", mop.Level);
        command.Parameters.AddWithValue("$mop_date", FormatDay(mop.Date));
        command.Parameters.AddWithValue("$description", mop.Description);
        command.Parameters.AddWithValue("$created_by", mop.CreatedBy);
        command.Parameters.AddWithValue("$created_at", mop.CreatedAtUtc.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("$source_email_id", (object?)mop.SourceEmailId ?? DBNull.Value);
        try
        {
            var id = Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
            return mop with { Id = id };
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode == 19 && mop.SourceEmailId is not null)
        {
            throw new InvalidOperationException("A MOP was already added from that Fiber Maintenance Notification.");
        }
    }

    public async Task<bool> DeleteAsync(int id, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM infrastructure_mops WHERE id = $id";
        command.Parameters.AddWithValue("$id", id);
        return await command.ExecuteNonQueryAsync(cancellationToken) > 0;
    }

    public async Task<IReadOnlyList<IntrusiveMop>> ListAsync(DateOnly? fromDate, int limit, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"""
            SELECT {Columns} FROM infrastructure_mops
            WHERE $from IS NULL OR mop_date >= $from
            ORDER BY mop_date DESC, id DESC LIMIT $limit
            """;
        command.Parameters.AddWithValue("$from", fromDate is { } day ? FormatDay(day) : DBNull.Value);
        command.Parameters.AddWithValue("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var mops = new List<IntrusiveMop>();
        while (await reader.ReadAsync(cancellationToken))
        {
            mops.Add(new IntrusiveMop(
                reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                DateOnly.ParseExact(reader.GetString(4), "yyyy-MM-dd", CultureInfo.InvariantCulture),
                reader.GetString(5), reader.GetString(6), DateTime.SpecifyKind(reader.GetDateTime(7), DateTimeKind.Utc),
                reader.IsDBNull(8) ? null : reader.GetInt32(8)));
        }
        return mops;
    }

    public async Task<IReadOnlyList<MopSuggestionSource>> GetFiberMaintenanceSourcesAsync(DateTime sinceUtc, int limit, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT e.id, e.status, e.subject, e.fields_json, e.last_sent_at, e.scheduled_at
            FROM operational_emails e
            WHERE e.template_key = 'fiber_maintenance_notice' AND e.bcc_copy_only = 0
              AND e.status IN ('sent', 'partial', 'processing', 'scheduled')
              AND e.created_at >= $since
              AND (e.group_id IS NULL OR e.id = (SELECT min(g.id) FROM operational_emails g WHERE g.group_id = e.group_id AND g.bcc_copy_only = 0))
              AND NOT EXISTS (SELECT 1 FROM infrastructure_mops m WHERE m.source_email_id = e.id)
            ORDER BY e.created_at DESC, e.id DESC LIMIT $limit
            """;
        command.Parameters.AddWithValue("$since", sinceUtc.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var sources = new List<MopSuggestionSource>();
        while (await reader.ReadAsync(cancellationToken))
        {
            sources.Add(new MopSuggestionSource(
                reader.GetInt32(0), reader.GetString(1), reader.GetString(2), TextFields(reader.IsDBNull(3) ? null : reader.GetString(3)),
                reader.IsDBNull(4) ? null : DateTime.SpecifyKind(reader.GetDateTime(4), DateTimeKind.Utc),
                reader.IsDBNull(5) ? null : DateTime.SpecifyKind(reader.GetDateTime(5), DateTimeKind.Utc)));
        }
        return sources;
    }

    private static IReadOnlyDictionary<string, string> TextFields(string? json)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(json)) return fields;
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object) return fields;
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (property.Value.ValueKind == JsonValueKind.String) fields[property.Name] = property.Value.GetString()!;
            }
        }
        catch (JsonException)
        {
            // A malformed snapshot still yields a suggestion from its subject.
        }
        return fields;
    }

    private static string FormatDay(DateOnly day) => day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
}
