using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteRssSettingsStore(SqliteConnectionFactory connections) : IRssSettingsStore
{
    public async Task<RssSettingsCatalog> GetCatalogAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        var keywords = new List<KeywordDirectoryEntry>();
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT id, word, weight FROM keywords ORDER BY weight DESC";
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                keywords.Add(new KeywordDirectoryEntry(
                    reader.GetInt32(0),
                    reader.IsDBNull(1) ? "" : reader.GetString(1),
                    reader.IsDBNull(2) ? null : reader.GetInt32(2)));
            }
        }

        var feeds = new List<FeedSourceEntry>();
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT id, url, name, is_active, reliability_tier FROM feed_sources";
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                feeds.Add(new FeedSourceEntry(
                    reader.GetInt32(0),
                    ReadString(reader, 1),
                    ReadString(reader, 2),
                    reader.IsDBNull(3) ? null : reader.GetBoolean(3),
                    ReadString(reader, 4) ?? "unknown"));
            }
        }
        return new RssSettingsCatalog(keywords, feeds);
    }

    public async Task AddKeywordsAsync(
        IReadOnlyList<KeywordDirectoryEntry> keywords,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        foreach (var keyword in keywords)
        {
            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = "INSERT OR IGNORE INTO keywords (word, weight) VALUES ($word, $weight)";
            command.Parameters.AddWithValue("$word", keyword.Word);
            command.Parameters.AddWithValue("$weight", (object?)keyword.Weight ?? DBNull.Value);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
        transaction.Commit();
    }

    public async Task AddFeedsAsync(IReadOnlyList<FeedSourceEntry> feeds, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        foreach (var feed in feeds)
        {
            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = "INSERT OR IGNORE INTO feed_sources (url, name, is_active, reliability_tier) VALUES ($url, $name, 1, $tier)";
            command.Parameters.AddWithValue("$url", (object?)feed.Url ?? DBNull.Value);
            command.Parameters.AddWithValue("$name", (object?)feed.Name ?? DBNull.Value);
            var tier = ValidateTier(feed.ReliabilityTier ?? "unknown");
            command.Parameters.AddWithValue("$tier", tier);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
        transaction.Commit();
    }

    public Task<int> UpsertKeywordsAsync(IReadOnlyList<KeywordDirectoryEntry> keywords, CancellationToken cancellationToken) =>
        UpsertAsync(
            keywords.Select(keyword => ((object)keyword.Word, (object?)keyword.Weight)).ToArray(),
            "SELECT 1 FROM keywords WHERE word = $key",
            "INSERT INTO keywords (word, weight) VALUES ($key, $value) ON CONFLICT(word) DO UPDATE SET weight = excluded.weight",
            cancellationToken);

    public async Task<int> UpsertFeedsAsync(IReadOnlyList<FeedSourceEntry> feeds, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var added = 0;
        foreach (var feed in feeds)
        {
            var tier = feed.ReliabilityTier is null ? null : ValidateTier(feed.ReliabilityTier);
            await using (var exists = connection.CreateCommand())
            {
                exists.Transaction = transaction;
                exists.CommandText = "SELECT 1 FROM feed_sources WHERE url = $url";
                exists.Parameters.AddWithValue("$url", feed.Url!);
                if (await exists.ExecuteScalarAsync(cancellationToken) is null) added++;
            }
            await using var upsert = connection.CreateCommand();
            upsert.Transaction = transaction;
            upsert.CommandText = """
                INSERT INTO feed_sources (url, name, is_active, reliability_tier)
                VALUES ($url, $name, 1, COALESCE($tier, 'unknown'))
                ON CONFLICT(url) DO UPDATE SET
                    name = excluded.name,
                    reliability_tier = CASE WHEN $tier IS NULL THEN feed_sources.reliability_tier ELSE excluded.reliability_tier END
                """;
            upsert.Parameters.AddWithValue("$url", feed.Url!);
            upsert.Parameters.AddWithValue("$name", (object?)feed.Name ?? DBNull.Value);
            upsert.Parameters.AddWithValue("$tier", (object?)tier ?? DBNull.Value);
            await upsert.ExecuteNonQueryAsync(cancellationToken);
        }
        transaction.Commit();
        return added;
    }

    public async Task<FeedSourceEntry?> UpdateFeedReliabilityTierAsync(
        int feedId,
        string reliabilityTier,
        CancellationToken cancellationToken)
    {
        var tier = ValidateTier(reliabilityTier);
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = "UPDATE feed_sources SET reliability_tier = $tier WHERE id = $id";
            update.Parameters.AddWithValue("$tier", tier);
            update.Parameters.AddWithValue("$id", feedId);
            if (await update.ExecuteNonQueryAsync(cancellationToken) == 0) return null;
        }
        await using var read = connection.CreateCommand();
        read.Transaction = transaction;
        read.CommandText = "SELECT id, url, name, is_active, reliability_tier FROM feed_sources WHERE id = $id";
        read.Parameters.AddWithValue("$id", feedId);
        await using var reader = await read.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken)) return null;
        var feed = new FeedSourceEntry(
            reader.GetInt32(0), ReadString(reader, 1), ReadString(reader, 2),
            reader.IsDBNull(3) ? null : reader.GetBoolean(3), ReadString(reader, 4) ?? "unknown");
        await reader.DisposeAsync();
        transaction.Commit();
        return feed;
    }

    /// <summary>Runs <paramref name="upsertSql"/> for each row in one transaction; counts rows that did not exist before.</summary>
    private async Task<int> UpsertAsync(
        IReadOnlyList<(object Key, object? Value)> rows, string existsSql, string upsertSql, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var added = 0;
        foreach (var (key, value) in rows)
        {
            await using (var exists = connection.CreateCommand())
            {
                exists.Transaction = transaction;
                exists.CommandText = existsSql;
                exists.Parameters.AddWithValue("$key", key);
                if (await exists.ExecuteScalarAsync(cancellationToken) is null) added++;
            }
            await using var upsert = connection.CreateCommand();
            upsert.Transaction = transaction;
            upsert.CommandText = upsertSql;
            upsert.Parameters.AddWithValue("$key", key);
            upsert.Parameters.AddWithValue("$value", value ?? DBNull.Value);
            await upsert.ExecuteNonQueryAsync(cancellationToken);
        }
        transaction.Commit();
        return added;
    }

    public async Task<KeywordDirectoryEntry?> UpdateKeywordWeightAsync(
        int keywordId,
        int weight,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await using var update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText = "UPDATE keywords SET weight = $weight WHERE id = $id";
        update.Parameters.AddWithValue("$weight", weight);
        update.Parameters.AddWithValue("$id", keywordId);
        if (await update.ExecuteNonQueryAsync(cancellationToken) == 0)
        {
            return null;
        }

        await using var read = connection.CreateCommand();
        read.Transaction = transaction;
        read.CommandText = "SELECT id, word, weight FROM keywords WHERE id = $id";
        read.Parameters.AddWithValue("$id", keywordId);
        await using var reader = await read.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }
        var result = new KeywordDirectoryEntry(reader.GetInt32(0), reader.GetString(1), reader.GetInt32(2));
        transaction.Commit();
        return result;
    }

    public Task DeleteKeywordAsync(int keywordId, CancellationToken cancellationToken) =>
        DeleteAsync("keywords", keywordId, cancellationToken);

    public Task DeleteFeedAsync(int feedId, CancellationToken cancellationToken) =>
        DeleteAsync("feed_sources", feedId, cancellationToken);

    private async Task DeleteAsync(string table, int id, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"DELETE FROM {table} WHERE id = $id";
        command.Parameters.AddWithValue("$id", id);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static string? ReadString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private static string ValidateTier(string value)
    {
        var tier = value.Trim().ToLowerInvariant();
        return tier is "unknown" or "low" or "medium" or "high"
            ? tier
            : throw new ArgumentException("reliability_tier must be unknown, low, medium, or high.");
    }
}
