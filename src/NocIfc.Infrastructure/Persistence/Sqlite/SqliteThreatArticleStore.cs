using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteThreatArticleStore(SqliteConnectionFactory connections) : IThreatArticleStore
{
    internal const string ArticleColumns = """
        id, title, link, summary, published_date, source, score, category, keywords_found,
        is_bubbled, story_group, full_content, ai_bluf, is_pinned, ingested_at,
        enrichment_status, enrichment_attempts, last_enrichment_error, last_enriched_at,
        score_base, manual_score_boost, legacy_score, score_status, score_method_version,
        score_assessed_at, score_details_json
        """;

    public Task<IReadOnlyList<ThreatArticle>> GetPinnedAsync(CancellationToken cancellationToken) =>
        GetArticleListAsync(
            "WHERE is_pinned = 1 ORDER BY published_date DESC",
            [],
            cancellationToken);

    public Task<IReadOnlyList<ThreatArticle>> GetLiveAsync(
        int limit,
        DateTime publishedAfterUtc,
        CancellationToken cancellationToken) =>
        GetArticleListAsync(
            $"WHERE published_date >= $published_after AND {SqliteArticleScoreSql.PrioritizedHighOrCritical} AND is_pinned = 0 ORDER BY score DESC LIMIT $limit",
            [
                ("$published_after", FormatDate(publishedAfterUtc)),
                ("$limit", limit),
            ],
            cancellationToken);

    public Task<IReadOnlyList<ThreatArticle>> GetRecentForInternalRiskAsync(
        int limit,
        DateTime publishedAfterUtc,
        CancellationToken cancellationToken) =>
        GetArticleListAsync(
            $"WHERE published_date >= $published_after AND {SqliteArticleScoreSql.RiskEvidenceWatchOrHigher} ORDER BY published_date DESC LIMIT $limit",
            [
                ("$published_after", FormatDate(publishedAfterUtc)),
                ("$limit", limit),
            ],
            cancellationToken);

    public async Task<ThreatArticlePage> GetPageAsync(
        string category,
        string categoryFilter,
        int page,
        int pageSize,
        string? searchTerm,
        int minimumScore,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);

        int total;
        await using (var count = connection.CreateCommand())
        {
            count.CommandText = $"SELECT COUNT(*) FROM articles{BuildFilters(count, category, categoryFilter, searchTerm, minimumScore)}";
            total = Convert.ToInt32(await count.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
        }
        var totalPages = Math.Max(1, (total + pageSize - 1) / pageSize);
        var currentPage = Math.Min(Math.Max(1, page), totalPages);
        var offset = (currentPage - 1) * pageSize;

        var items = new List<ThreatArticle>();
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = $"SELECT {ArticleColumns} FROM articles{BuildFilters(command, category, categoryFilter, searchTerm, minimumScore)} {OrderBy(category)} LIMIT $limit OFFSET $offset";
            command.Parameters.AddWithValue("$limit", pageSize);
            command.Parameters.AddWithValue("$offset", offset);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                items.Add(ReadArticle(reader));
            }
        }
        return new ThreatArticlePage(items, total, totalPages, currentPage);
    }

    public async Task<IReadOnlyList<ThreatArticle>> SearchArticlesAsync(
        DateTime publishedAfterUtc,
        IReadOnlyList<string> terms,
        int limit,
        CancellationToken cancellationToken)
    {
        if (terms.Count == 0)
        {
            return [];
        }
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
            SELECT {ArticleColumns}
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
            articles.Add(ReadArticle(reader));
        }
        return articles;
    }

    public async Task<ThreatArticleDetail?> GetDetailAsync(int articleId, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        ThreatArticle article;
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = $"SELECT {ArticleColumns} FROM articles WHERE id = $id LIMIT 1";
            command.Parameters.AddWithValue("$id", articleId);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return null;
            }
            article = ReadArticle(reader);
        }

        var weights = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT word, weight FROM keywords";
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                var word = ReadString(reader, 0);
                if (word is not null)
                {
                    weights[word] = reader.IsDBNull(1) ? 0 : reader.GetInt32(1);
                }
            }
        }

        var matchedKeywords = new List<ThreatArticleKeyword>();
        var totalKeywordScore = 0;
        foreach (var word in article.KeywordsFound ?? [])
        {
            var weight = weights.GetValueOrDefault(word, 0);
            matchedKeywords.Add(new ThreatArticleKeyword(word, weight));
            totalKeywordScore += weight;
        }

        return new ThreatArticleDetail(article, matchedKeywords, totalKeywordScore);
    }

    public async Task<IReadOnlyList<ThreatArticle>> GetByIdsAsync(
        IReadOnlyList<int> articleIds,
        CancellationToken cancellationToken)
    {
        if (articleIds.Count == 0)
        {
            return [];
        }
        if (articleIds.Count > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(articleIds), "At most 100 article IDs are allowed.");
        }

        var ids = articleIds.Distinct().ToArray();
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        var parameters = ids.Select((id, index) =>
        {
            var name = $"$id{index}";
            command.Parameters.AddWithValue(name, id);
            return name;
        });
        command.CommandText = $"SELECT {ArticleColumns} FROM articles WHERE id IN ({string.Join(", ", parameters)}) ORDER BY id";
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var articles = new List<ThreatArticle>();
        while (await reader.ReadAsync(cancellationToken))
        {
            articles.Add(ReadArticle(reader));
        }
        return articles;
    }

    public async Task<bool> SaveAiBlufAsync(int articleId, string bluf, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE articles SET ai_bluf = $bluf WHERE id = $id";
        command.Parameters.AddWithValue("$bluf", bluf);
        command.Parameters.AddWithValue("$id", articleId);
        return await command.ExecuteNonQueryAsync(cancellationToken) > 0;
    }

    public async Task TogglePinAsync(int articleId, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE articles SET is_pinned = CASE WHEN is_pinned = 1 THEN 0 ELSE 1 END WHERE id = $id";
        command.Parameters.AddWithValue("$id", articleId);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task BoostScoreAsync(int articleId, int amount, CancellationToken cancellationToken)
    {
        if (articleId <= 0) throw new ArgumentOutOfRangeException(nameof(articleId));
        if (amount is < 1 or > 100) throw new ArgumentOutOfRangeException(nameof(amount));
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        double? score;
        double? scoreBase;
        int currentBoost;
        int? methodVersion;
        ArticleScoreDetails? details;
        await using (var read = connection.CreateCommand())
        {
            read.Transaction = transaction;
            read.CommandText = "SELECT score, score_base, manual_score_boost, score_method_version, score_details_json FROM articles WHERE id = $id";
            read.Parameters.AddWithValue("$id", articleId);
            await using var reader = await read.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken)) return;
            score = reader.IsDBNull(0) ? null : reader.GetDouble(0);
            scoreBase = reader.IsDBNull(1) ? null : reader.GetDouble(1);
            currentBoost = reader.IsDBNull(2) ? 0 : reader.GetInt32(2);
            methodVersion = reader.IsDBNull(3) ? null : reader.GetInt32(3);
            details = ReadScoreDetails(reader, 4);
        }

        var nextBoost = (int)Math.Min(100L, (long)currentBoost + amount);
        var effectiveScore = Math.Min(100, (scoreBase ?? score ?? 0) + nextBoost);
        var factors = (details?.Factors ?? [])
            .Where(factor => factor.Name != ArticleScoreFactorNames.ManualBoost)
            .Take(9)
            .Append(new ArticleScoreFactor(
                ArticleScoreFactorNames.ManualBoost,
                nextBoost,
                nextBoost > currentBoost ? ArticleScoreFactorEffects.Increases : ArticleScoreFactorEffects.Neutral,
                $"Operator-applied manual score boost; recorded amount is {nextBoost}.",
                []))
            .ToArray();
        var updatedDetails = new ArticleScoreDetails(
            details?.Confidence ?? ArticleScoreConfidenceLevels.Unknown,
            details?.SourceQuality ?? "unknown",
            details?.MethodVersion ?? methodVersion,
            details?.PublisherHosts ?? [],
            factors);
        var detailsJson = JsonSerializer.Serialize(updatedDetails, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        if (detailsJson.Length > 16_384)
            throw new InvalidOperationException("Article score details exceed the 16 KiB storage limit.");

        await using var update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText = """
            UPDATE articles
            SET score = $score, manual_score_boost = $boost, is_bubbled = $bubbled,
                score_details_json = $details
            WHERE id = $id
            """;
        update.Parameters.AddWithValue("$score", effectiveScore);
        update.Parameters.AddWithValue("$boost", nextBoost);
        update.Parameters.AddWithValue("$bubbled", ArticleScoreBands.FromScore(effectiveScore) is ArticleScoreBands.High or ArticleScoreBands.Critical);
        update.Parameters.AddWithValue("$details", detailsJson);
        update.Parameters.AddWithValue("$id", articleId);
        await update.ExecuteNonQueryAsync(cancellationToken);
        transaction.Commit();
    }

    private static string BuildFilters(
        SqliteCommand command,
        string category,
        string categoryFilter,
        string? searchTerm,
        int minimumScore)
    {
        var filters = new List<string>();
        if (category == "pinned")
        {
            filters.Add("is_pinned = 1");
        }
        else if (category == "live")
        {
            filters.Add($"{SqliteArticleScoreSql.PrioritizedHighOrCritical} AND is_pinned = 0");
        }
        else if (category == "low")
        {
            filters.Add($"{SqliteArticleScoreSql.ScoredLow} AND is_pinned = 0");
        }
        else if (category == "unscored")
        {
            filters.Add($"({SqliteArticleScoreSql.Unscored})");
        }

        if (categoryFilter != "All")
        {
            filters.Add("category = $category_filter");
            command.Parameters.AddWithValue("$category_filter", categoryFilter);
        }
        if (!string.IsNullOrEmpty(searchTerm))
        {
            filters.Add("(title LIKE $search OR summary LIKE $search)");
            command.Parameters.AddWithValue("$search", $"%{searchTerm}%");
        }
        if (category == "search" && minimumScore > 0)
        {
            filters.Add("score >= $minimum_score");
            command.Parameters.AddWithValue("$minimum_score", minimumScore);
        }
        return filters.Count == 0 ? "" : $" WHERE {string.Join(" AND ", filters)}";
    }

    private static string OrderBy(string category) => category is "pinned" or "live" or "low" or "unscored"
        ? "ORDER BY published_date DESC"
        : "ORDER BY score DESC, published_date DESC";

    private async Task<IReadOnlyList<ThreatArticle>> GetArticleListAsync(
        string filterAndOrder,
        IReadOnlyList<(string Name, object Value)> parameters,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {ArticleColumns} FROM articles {filterAndOrder}";
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var articles = new List<ThreatArticle>();
        while (await reader.ReadAsync(cancellationToken))
        {
            articles.Add(ReadArticle(reader));
        }
        return articles;
    }

    internal static ThreatArticle ReadArticle(SqliteDataReader reader) => new(
        reader.GetInt32(0),
        ReadString(reader, 1),
        ReadString(reader, 2),
        ReadString(reader, 3),
        ReadDateTime(reader, 4),
        ReadString(reader, 5),
        reader.IsDBNull(6) ? null : reader.GetDouble(6),
        ReadString(reader, 7),
        ReadKeywords(reader, 8),
        reader.IsDBNull(9) ? null : reader.GetBoolean(9),
        ReadString(reader, 10),
        ReadString(reader, 11),
        ReadString(reader, 12),
        reader.IsDBNull(13) ? null : reader.GetBoolean(13),
        ReadDateTime(reader, 14),
        ReadString(reader, 15),
        reader.IsDBNull(16) ? null : reader.GetInt32(16),
        ReadString(reader, 17),
        ReadDateTime(reader, 18),
        ReadScoreAssessment(reader));

    private static ArticleScoreAssessment ReadScoreAssessment(SqliteDataReader reader)
    {
        var status = ReadString(reader, 22) ?? ArticleScoreStatuses.Legacy;
        if (status is not (ArticleScoreStatuses.Legacy or ArticleScoreStatuses.Scored
            or ArticleScoreStatuses.Uncertain or ArticleScoreStatuses.Unscored))
        {
            status = ArticleScoreStatuses.Unscored;
        }

        double? scoreBase = reader.IsDBNull(19) ? null : reader.GetDouble(19);
        double? effectiveScore = reader.IsDBNull(6) ? scoreBase : reader.GetDouble(6);
        var details = ReadScoreDetails(reader, 25);
        var confidence = details?.Confidence is ArticleScoreConfidenceLevels.High
            or ArticleScoreConfidenceLevels.Medium or ArticleScoreConfidenceLevels.Low
            or ArticleScoreConfidenceLevels.Unknown
                ? details.Confidence
                : ArticleScoreConfidenceLevels.Unknown;
        var sourceQuality = details?.SourceQuality is "unknown" or "low" or "medium" or "high"
            ? details.SourceQuality
            : "unknown";
        var hasNewScore = status is (ArticleScoreStatuses.Scored or ArticleScoreStatuses.Uncertain)
            && scoreBase is >= 0 and <= 100
            && effectiveScore is >= 0 and <= 100;
        if (!hasNewScore && status is (ArticleScoreStatuses.Scored or ArticleScoreStatuses.Uncertain))
        {
            status = ArticleScoreStatuses.Unscored;
        }

        return new ArticleScoreAssessment(
            scoreBase,
            reader.GetInt32(20),
            reader.IsDBNull(21) ? null : reader.GetDouble(21),
            hasNewScore ? ArticleScoreBands.FromScore(effectiveScore) : null,
            status,
            confidence,
            sourceQuality,
            reader.IsDBNull(23) ? null : reader.GetInt32(23),
            ReadDateTime(reader, 24),
            details?.Factors ?? [],
            details?.PublisherHosts ?? []);
    }

    private static ArticleScoreDetails? ReadScoreDetails(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal)) return null;
        try
        {
            return JsonSerializer.Deserialize<ArticleScoreDetails>(
                reader.GetString(ordinal), new JsonSerializerOptions(JsonSerializerDefaults.Web));
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static IReadOnlyList<string>? ReadKeywords(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal)
            ? null
            : JsonSerializer.Deserialize<string[]>(reader.GetString(ordinal)) ?? [];

    private static string? ReadString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private static string FormatDate(DateTime value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);

    private static DateTime? ReadDateTime(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal))
        {
            return null;
        }
        return DateTime.SpecifyKind(reader.GetDateTime(ordinal), DateTimeKind.Unspecified);
    }
}
