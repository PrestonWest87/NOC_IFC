using System.Globalization;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteThreatHuntingStore(SqliteConnectionFactory connections) : IThreatHuntingStore
{
    public async Task<IReadOnlyList<ExtractedIocEntry>> GetRecentIocsAsync(
        DateTime detectedAfterUtc,
        int limit,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT i.id, i.indicator_type, i.indicator_value, i.context, i.detected_at,
                   a.link, a.title
            FROM extracted_iocs AS i
            LEFT JOIN articles AS a ON a.id = i.article_id
            WHERE i.detected_at >= $detected_after
            ORDER BY i.detected_at DESC, i.id DESC
            LIMIT $limit
            """;
        command.Parameters.AddWithValue("$detected_after", FormatDate(detectedAfterUtc));
        command.Parameters.AddWithValue("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var rows = new List<ExtractedIocEntry>();
        while (await reader.ReadAsync(cancellationToken))
        {
            rows.Add(new ExtractedIocEntry(
                reader.GetInt32(0), ReadString(reader, 1), ReadString(reader, 2), ReadString(reader, 3),
                ReadDateTime(reader, 4), ReadString(reader, 5), ReadString(reader, 6)));
        }
        return rows;
    }

    public async Task<IReadOnlyList<ThreatArticle>> SearchArticlesAsync(
        DateTime publishedAfterUtc,
        IReadOnlyList<string> terms,
        int limit,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        var termFilters = new List<string>();
        for (var index = 0; index < terms.Count; index++)
        {
            var parameter = $"$term{index}";
            var escaped = terms[index].Replace("\\", "\\\\", StringComparison.Ordinal)
                .Replace("%", "\\%", StringComparison.Ordinal)
                .Replace("_", "\\_", StringComparison.Ordinal);
            termFilters.Add($"(title LIKE {parameter} ESCAPE '\\' OR summary LIKE {parameter} ESCAPE '\\' OR full_content LIKE {parameter} ESCAPE '\\')");
            command.Parameters.AddWithValue(parameter, $"%{escaped}%");
        }
        command.CommandText = $"""
            SELECT {SqliteThreatArticleStore.ArticleColumns}
            FROM articles
            WHERE published_date >= $published_after AND published_date <= $published_before
              AND ({string.Join(" OR ", termFilters)})
            ORDER BY published_date DESC, id DESC
            LIMIT $limit
            """;
        command.Parameters.AddWithValue("$published_after", FormatDate(publishedAfterUtc));
        command.Parameters.AddWithValue("$published_before", FormatDate(DateTime.UtcNow));
        command.Parameters.AddWithValue("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var articles = new List<ThreatArticle>();
        while (await reader.ReadAsync(cancellationToken))
        {
            articles.Add(SqliteThreatArticleStore.ReadArticle(reader));
        }
        return articles;
    }

    public async Task<PagedElasticEvents> GetElasticEventsAsync(
        DateTime createdAfterUtc,
        int page,
        int pageSize,
        int hoursBack,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        int total;
        await using (var count = connection.CreateCommand())
        {
            count.CommandText = "SELECT COUNT(*) FROM elastic_events WHERE timestamp >= $created_after";
            count.Parameters.AddWithValue("$created_after", FormatDate(createdAfterUtc));
            total = Convert.ToInt32(await count.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
        }
        var offset = ((long)page - 1) * pageSize;
        var events = new List<ElasticEventEntry>();
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT id, timestamp, index_name, severity, message, source_ip, event_category
                FROM elastic_events
                WHERE timestamp >= $created_after
                ORDER BY timestamp DESC, id DESC
                LIMIT $page_size OFFSET $offset
                """;
            command.Parameters.AddWithValue("$created_after", FormatDate(createdAfterUtc));
            command.Parameters.AddWithValue("$page_size", pageSize);
            command.Parameters.AddWithValue("$offset", offset);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                events.Add(new ElasticEventEntry(
                    reader.GetString(0), ReadDateTime(reader, 1), ReadString(reader, 2),
                    ReadString(reader, 3), ReadString(reader, 4), ReadString(reader, 5), ReadString(reader, 6)));
            }
        }
        return new PagedElasticEvents(events, total, page, pageSize, hoursBack);
    }

    public async Task<int> AddElasticEventsAsync(
        IReadOnlyList<ElasticEventEntry> events,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT OR IGNORE INTO elastic_events
                (id, timestamp, index_name, severity, message, source_ip, event_category)
            SELECT $id, $timestamp, $index_name, $severity, $message, $source_ip, $event_category
            WHERE NOT EXISTS (
                SELECT 1 FROM elastic_events
                WHERE id = $id OR ($legacy_id IS NOT NULL AND id = $legacy_id)
            )
            """;
        var id = command.Parameters.Add("$id", SqliteType.Text);
        var legacyId = command.Parameters.Add("$legacy_id", SqliteType.Text);
        var timestamp = command.Parameters.Add("$timestamp", SqliteType.Text);
        var indexName = command.Parameters.Add("$index_name", SqliteType.Text);
        var severity = command.Parameters.Add("$severity", SqliteType.Text);
        var message = command.Parameters.Add("$message", SqliteType.Text);
        var sourceIp = command.Parameters.Add("$source_ip", SqliteType.Text);
        var eventCategory = command.Parameters.Add("$event_category", SqliteType.Text);
        var imported = 0;
        foreach (var item in events)
        {
            if (string.IsNullOrWhiteSpace(item.Id))
            {
                continue;
            }
            id.Value = item.Id;
            legacyId.Value = (object?)item.LegacyId ?? DBNull.Value;
            timestamp.Value = FormatDate(item.Timestamp ?? DateTime.UtcNow);
            indexName.Value = (object?)item.IndexName ?? DBNull.Value;
            severity.Value = (object?)item.Severity ?? DBNull.Value;
            message.Value = (object?)item.Message ?? DBNull.Value;
            sourceIp.Value = (object?)item.SourceIp ?? DBNull.Value;
            eventCategory.Value = (object?)item.EventCategory ?? DBNull.Value;
            imported += await command.ExecuteNonQueryAsync(cancellationToken);
        }
        transaction.Commit();
        return imported;
    }

    private static string FormatDate(DateTime value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);

    private static string? ReadString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private static DateTime? ReadDateTime(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal))
        {
            return null;
        }
        return DateTime.SpecifyKind(reader.GetDateTime(ordinal), DateTimeKind.Unspecified);
    }
}
