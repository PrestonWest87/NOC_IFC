using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Domain.Threat;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteRssIngestionStore(SqliteConnectionFactory connections) : IRssIngestionStore, IArticleRescoreStore
{
    private const int MaxFuzzyTitleComparisons = 2_000;
    private const int MaxFuzzyTitleCharacters = 128;
    private static readonly Regex CvePattern = new(@"\bCVE-\d{4}-\d{4,}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public async Task<IReadOnlyList<string>> GetRecentLinksAsync(
        DateTime publishedAfterUtc,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT link FROM articles WHERE published_date >= $published_after AND link IS NOT NULL";
        command.Parameters.AddWithValue("$published_after", FormatDate(publishedAfterUtc));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var links = new List<string>();
        while (await reader.ReadAsync(cancellationToken)) links.Add(reader.GetString(0));
        return links;
    }

    public async Task<int> InsertArticlesAsync(
        IReadOnlyList<RssArticleIngestCandidate> articles,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var added = 0;
        var ingestedAt = DateTime.UtcNow;
        foreach (var article in articles)
        {
            var assessment = article.ScoreAssessment;
            ValidateAssessment(assessment);
            var score = assessment.AutomatedScore is { } scoreBase
                ? Math.Min(100, scoreBase + assessment.ManualScoreBoost)
                : (double?)null;
            var band = ArticleScoreBands.FromScore(score);
            var detailsJson = assessment.Status is ArticleScoreStatuses.Scored or ArticleScoreStatuses.Uncertain
                ? JsonSerializer.Serialize(new ArticleScoreDetails(
                    assessment.Confidence,
                    assessment.SourceQuality,
                    assessment.MethodVersion,
                    assessment.PublisherHosts ?? [],
                    assessment.Factors),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web))
                : null;
            if (detailsJson is { Length: > 16_384 })
                throw new ArgumentOutOfRangeException(nameof(articles), "Article score details must be 16 KiB or smaller.");
            var isBubbled = band is ArticleScoreBands.High or ArticleScoreBands.Critical;
            await using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT OR IGNORE INTO articles (
                    title, link, summary, published_date, source, score, category, keywords_found,
                    is_bubbled, full_content, is_pinned, ingested_at, enrichment_status, enrichment_attempts,
                    score_base, manual_score_boost, legacy_score, score_status, score_method_version,
                    score_assessed_at, score_details_json
                ) VALUES (
                    $title, $link, $summary, $published_date, $source, $score, $category, $keywords,
                    $is_bubbled, NULL, 0, $ingested_at, $enrichment_status, 0,
                    $score_base, $manual_score_boost, NULL, $score_status, $score_method_version,
                    $score_assessed_at, $score_details_json
                )
                """;
            AddNullable(insert, "$title", article.Title);
            insert.Parameters.AddWithValue("$link", article.Link);
            AddNullable(insert, "$summary", article.Summary);
            insert.Parameters.AddWithValue("$published_date", (object?)(article.PublishedDateUtc is { } published ? FormatDate(published) : null) ?? DBNull.Value);
            AddNullable(insert, "$source", article.Source);
            AddNullable(insert, "$score", score);
            insert.Parameters.AddWithValue("$category", article.Category);
            insert.Parameters.AddWithValue("$keywords", JsonSerializer.Serialize(article.KeywordsFound));
            insert.Parameters.AddWithValue("$is_bubbled", isBubbled);
            insert.Parameters.AddWithValue("$ingested_at", FormatDate(ingestedAt));
            insert.Parameters.AddWithValue("$enrichment_status", assessment.Status == ArticleScoreStatuses.Scored && score >= 40 ? "pending" : "enriched");
            AddNullable(insert, "$score_base", assessment.AutomatedScore);
            insert.Parameters.AddWithValue("$manual_score_boost", assessment.ManualScoreBoost);
            insert.Parameters.AddWithValue("$score_status", assessment.Status);
            AddNullable(insert, "$score_method_version", assessment.MethodVersion);
            AddNullableDate(insert, "$score_assessed_at", assessment.AssessedAt);
            AddNullable(insert, "$score_details_json", detailsJson);
            if (await insert.ExecuteNonQueryAsync(cancellationToken) == 0) continue;

            await using var idCommand = connection.CreateCommand();
            idCommand.Transaction = transaction;
            idCommand.CommandText = "SELECT last_insert_rowid()";
            var articleId = Convert.ToInt32(await idCommand.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
            foreach (var ioc in article.Iocs)
            {
                await using var insertIoc = connection.CreateCommand();
                insertIoc.Transaction = transaction;
                insertIoc.CommandText = """
                    INSERT INTO extracted_iocs (article_id, indicator_type, indicator_value, context, detected_at)
                    VALUES ($article_id, $type, $indicator, $context, $detected_at)
                    """;
                insertIoc.Parameters.AddWithValue("$article_id", articleId);
                insertIoc.Parameters.AddWithValue("$type", ioc.Type);
                insertIoc.Parameters.AddWithValue("$indicator", ioc.Indicator);
                insertIoc.Parameters.AddWithValue("$context", ioc.Context);
                insertIoc.Parameters.AddWithValue("$detected_at", FormatDate(ingestedAt));
                await insertIoc.ExecuteNonQueryAsync(cancellationToken);
            }
            added++;
        }
        transaction.Commit();
        return added;
    }

    public async Task<ArticleRescoreCounts> GetRescoreCountsAsync(int methodVersion, CancellationToken cancellationToken)
    {
        if (methodVersion <= 0) throw new ArgumentOutOfRangeException(nameof(methodVersion));
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT COUNT(*),
                   SUM(CASE WHEN legacy_score IS NOT NULL OR score IS NOT NULL THEN 1 ELSE 0 END),
                   SUM(CASE WHEN score_status = 'legacy' THEN 1 ELSE 0 END),
                   SUM(CASE WHEN score_status = 'unscored' THEN 1 ELSE 0 END)
            FROM articles
            WHERE score_method_version IS NULL OR score_method_version < $methodVersion
            """;
        command.Parameters.AddWithValue("$methodVersion", methodVersion);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken)) return new ArticleRescoreCounts(0, 0, 0, 0);
        return new ArticleRescoreCounts(
            Convert.ToInt32(reader.GetInt64(0), CultureInfo.InvariantCulture),
            reader.IsDBNull(1) ? 0 : Convert.ToInt32(reader.GetInt64(1), CultureInfo.InvariantCulture),
            reader.IsDBNull(2) ? 0 : Convert.ToInt32(reader.GetInt64(2), CultureInfo.InvariantCulture),
            reader.IsDBNull(3) ? 0 : Convert.ToInt32(reader.GetInt64(3), CultureInfo.InvariantCulture));
    }

    public async Task<IReadOnlyList<ArticleRescoreCandidate>> GetRescoreBatchAsync(
        int afterId,
        int methodVersion,
        int limit,
        CancellationToken cancellationToken)
    {
        if (afterId < 0) throw new ArgumentOutOfRangeException(nameof(afterId));
        if (methodVersion <= 0) throw new ArgumentOutOfRangeException(nameof(methodVersion));
        if (limit is < 1 or > 100) throw new ArgumentOutOfRangeException(nameof(limit), "Rescore batches must contain 1 to 100 rows.");
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, title, summary, link, published_date, source, category, keywords_found,
                   is_pinned, story_group, score, score_base, manual_score_boost, legacy_score,
                   score_status, score_method_version, score_assessed_at, score_details_json
            FROM articles
            WHERE id > $afterId AND (score_method_version IS NULL OR score_method_version < $methodVersion)
            ORDER BY id
            LIMIT $limit
            """;
        command.Parameters.AddWithValue("$afterId", afterId);
        command.Parameters.AddWithValue("$methodVersion", methodVersion);
        command.Parameters.AddWithValue("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var candidates = new List<ArticleRescoreCandidate>();
        while (await reader.ReadAsync(cancellationToken))
        {
            candidates.Add(new ArticleRescoreCandidate(
                reader.GetInt32(0),
                ReadString(reader, 1),
                ReadString(reader, 2),
                ReadString(reader, 3),
                ReadDateTime(reader, 4),
                ReadString(reader, 5),
                ReadString(reader, 6),
                ReadString(reader, 7),
                reader.IsDBNull(8) ? null : reader.GetBoolean(8),
                ReadString(reader, 9),
                reader.IsDBNull(10) ? null : reader.GetDouble(10),
                reader.IsDBNull(11) ? null : reader.GetDouble(11),
                reader.IsDBNull(12) ? 0 : reader.GetInt32(12),
                reader.IsDBNull(13) ? null : reader.GetDouble(13),
                ReadString(reader, 14) ?? ArticleScoreStatuses.Legacy,
                reader.IsDBNull(15) ? null : reader.GetInt32(15),
                ReadDateTime(reader, 16),
                ReadString(reader, 17)));
        }
        return candidates;
    }

    public async Task ApplyRescoreBatchAsync(
        IReadOnlyList<ArticleRescoreUpdate> updates,
        CancellationToken cancellationToken)
    {
        if (updates.Count is < 1 or > 100) throw new ArgumentOutOfRangeException(nameof(updates), "Rescore batches must contain 1 to 100 rows.");
        foreach (var update in updates) ValidateRescoreUpdate(update);

        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        foreach (var update in updates)
        {
            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                UPDATE articles
                SET legacy_score = COALESCE(legacy_score, $legacyScore),
                    score_base = $scoreBase,
                    score = $score,
                    score_status = $scoreStatus,
                    score_method_version = $methodVersion,
                    score_assessed_at = $assessedAt,
                    score_details_json = $detailsJson,
                    is_bubbled = $isBubbled
                WHERE id = $id
                """;
            command.Parameters.AddWithValue("$legacyScore", (object?)update.LegacyScore ?? DBNull.Value);
            command.Parameters.AddWithValue("$scoreBase", (object?)update.ScoreBase ?? DBNull.Value);
            command.Parameters.AddWithValue("$score", (object?)update.Score ?? DBNull.Value);
            command.Parameters.AddWithValue("$scoreStatus", update.ScoreStatus);
            command.Parameters.AddWithValue("$methodVersion", (object?)update.ScoreMethodVersion ?? DBNull.Value);
            AddNullableDate(command, "$assessedAt", update.ScoreAssessedAt);
            AddNullable(command, "$detailsJson", update.ScoreDetailsJson);
            command.Parameters.AddWithValue("$isBubbled", update.IsBubbled);
            command.Parameters.AddWithValue("$id", update.Id);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
        transaction.Commit();
    }

    public async Task<int> AssignStoryGroupsAsync(
        DateTime publishedAfterUtc,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        var headers = new List<ArticleHeader>();
        var nowUtc = DateTime.UtcNow;
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT id, title, link, source, published_date, category, substr(summary, 1, 4096), story_group
                FROM articles
                WHERE (published_date >= $published_after OR published_date IS NULL OR COALESCE(is_pinned, 0) = 1)
                  AND (published_date IS NULL OR published_date <= $now)
                ORDER BY published_date, id
                """;
            command.Parameters.AddWithValue("$published_after", FormatDate(publishedAfterUtc));
            command.Parameters.AddWithValue("$now", FormatDate(nowUtc));
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                headers.Add(new ArticleHeader(
                    reader.GetInt32(0), ReadString(reader, 1), ReadString(reader, 2), ReadString(reader, 3),
                    ReadDateTime(reader, 4), ReadString(reader, 5), ReadString(reader, 6), ReadString(reader, 7)));
            }
        }
        var parent = Enumerable.Range(0, headers.Count).ToArray();
        int Root(int index) => parent[index] == index ? index : parent[index] = Root(parent[index]);
        void Join(int first, int second)
        {
            var left = Root(first);
            var right = Root(second);
            if (left != right) parent[Math.Max(left, right)] = Math.Min(left, right);
        }

        var cveMembers = new Dictionary<string, int>(StringComparer.Ordinal);
        var existingGroupMembers = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var index = 0; index < headers.Count; index++)
        {
            var article = headers[index];
            if (!string.IsNullOrWhiteSpace(article.StoryGroup))
            {
                if (existingGroupMembers.TryGetValue(article.StoryGroup, out var existing)) Join(index, existing);
                else existingGroupMembers[article.StoryGroup] = index;
            }
            foreach (var match in CvePattern.Matches($"{article.Title} {article.Summary}").Cast<Match>())
            {
                var cve = match.Value.ToUpperInvariant();
                if (cveMembers.TryGetValue(cve, out var existing)) Join(index, existing);
                else cveMembers[cve] = index;
            }
        }

        var dated = Enumerable.Range(0, headers.Count)
            .Where(index => headers[index].PublishedDate is not null && !string.IsNullOrWhiteSpace(headers[index].Title))
            .OrderBy(index => headers[index].PublishedDate)
            .ToArray();
        var comparisons = 0;
        var comparisonLimitReached = false;
        for (var position = 0; position < dated.Length; position++)
        {
            var leftIndex = dated[position];
            var left = headers[leftIndex];
            var leftTitle = NormalizeTitle(left.Title);
            for (var next = position + 1; next < dated.Length; next++)
            {
                var rightIndex = dated[next];
                var right = headers[rightIndex];
                if (right.PublishedDate!.Value - left.PublishedDate!.Value > TimeSpan.FromHours(24)) break;
                if (string.IsNullOrWhiteSpace(left.Category)
                    || !string.Equals(left.Category, right.Category, StringComparison.Ordinal)) continue;
                if (comparisons >= MaxFuzzyTitleComparisons)
                {
                    comparisonLimitReached = true;
                    break;
                }
                comparisons++;
                if (TitleRatio(leftTitle, NormalizeTitle(right.Title)) >= 90) Join(leftIndex, rightIndex);
            }
            if (comparisonLimitReached) break;
        }

        var groups = Enumerable.Range(0, headers.Count)
            .GroupBy(Root)
            .Select(group => group.Select(index => headers[index]).ToArray())
            .Where(group => group.Length > 1)
            .ToArray();
        if (groups.Length == 0) return 0;

        using var transaction = connection.BeginTransaction();
        foreach (var group in groups)
        {
            var groupId = StableGroupId(group);
            foreach (var article in group)
            {
                if (article.StoryGroup == groupId) continue;
                await using var update = connection.CreateCommand();
                update.Transaction = transaction;
                update.CommandText = "UPDATE articles SET story_group = $groupId WHERE id = $id";
                update.Parameters.AddWithValue("$groupId", groupId);
                update.Parameters.AddWithValue("$id", article.Id);
                await update.ExecuteNonQueryAsync(cancellationToken);
            }
        }
        transaction.Commit();
        return groups.Length;
    }

    private static double TitleRatio(string first, string second)
    {
        var totalLength = first.Length + second.Length;
        if (totalLength == 0) return 100;
        // shortcut: title grouping checks at most 2,000 pairs up to 128 characters; add indexed candidate matching if feed volume grows.
        if (first.Length > MaxFuzzyTitleCharacters || second.Length > MaxFuzzyTitleCharacters)
        {
            return string.Equals(first, second, StringComparison.Ordinal) ? 100 : 0;
        }
        if (2.0 * Math.Min(first.Length, second.Length) / totalLength * 100 < 90) return 0;
        var previous = new int[second.Length + 1];
        var current = new int[second.Length + 1];
        foreach (var left in first)
        {
            current[0] = 0;
            for (var index = 0; index < second.Length; index++)
            {
                current[index + 1] = left == second[index]
                    ? previous[index] + 1
                    : Math.Max(current[index], previous[index + 1]);
            }
            (previous, current) = (current, previous);
        }
        return 200.0 * previous[^1] / totalLength;
    }

    private static string StableGroupId(IReadOnlyList<ArticleHeader> group)
    {
        var existing = group.Select(article => article.StoryGroup)
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Order(StringComparer.Ordinal)
            .FirstOrDefault();
        if (existing is { Length: 64 } && existing.All(character =>
                character is >= '0' and <= '9' or >= 'a' and <= 'f'))
        {
            return existing;
        }

        var cves = group.SelectMany(ArticleCves).Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal).ToArray();
        var firstPublishedDate = group.Select(article => article.PublishedDate)
            .Where(published => published is not null)
            .Select(published => published!.Value.Date)
            .DefaultIfEmpty()
            .Min();
        var seed = cves.Length > 0
            ? $"cve:{cves[0]}"
            : $"title:{firstPublishedDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}:{group[0].Category?.Trim().ToLowerInvariant()}:{group.Select(article => NormalizeTitle(article.Title)).Order(StringComparer.Ordinal).First()}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(seed))).ToLowerInvariant();
    }

    private static IEnumerable<string> ArticleCves(ArticleHeader article) =>
        CvePattern.Matches($"{article.Title} {article.Summary}")
            .Cast<Match>()
            .Select(match => match.Value.ToUpperInvariant());

    private static string NormalizeTitle(string? title) => (title ?? "").Trim().ToLowerInvariant();

    private static void AddNullable(SqliteCommand command, string name, object? value) =>
        command.Parameters.AddWithValue(name, value ?? DBNull.Value);

    private static void AddNullableDate(SqliteCommand command, string name, DateTime? value) =>
        AddNullable(command, name, value is { } date ? FormatDate(date) : null);

    private static void ValidateAssessment(ArticleScoreAssessment assessment)
    {
        if (assessment.Status is not (ArticleScoreStatuses.Scored or ArticleScoreStatuses.Uncertain or ArticleScoreStatuses.Unscored))
            throw new ArgumentException("New RSS articles must be scored, uncertain, or unscored.", nameof(assessment));
        if (assessment.ManualScoreBoost is < 0 or > 100)
            throw new ArgumentOutOfRangeException(nameof(assessment), "manual_score_boost must be between 0 and 100.");
        if (assessment.AutomatedScore is { } score && (!double.IsFinite(score) || score is < 0 or > 100))
            throw new ArgumentOutOfRangeException(nameof(assessment), "automated_score must be between 0 and 100.");
        if (assessment.Status is ArticleScoreStatuses.Scored or ArticleScoreStatuses.Uncertain
            && (assessment.AutomatedScore is null || assessment.MethodVersion is null or <= 0 || assessment.AssessedAt is null))
            throw new ArgumentException("A scored assessment requires a bounded score, method version, and assessment time.", nameof(assessment));
        if (assessment.Status == ArticleScoreStatuses.Unscored && assessment.AutomatedScore is not null)
            throw new ArgumentException("An unscored article cannot have an automated score.", nameof(assessment));
    }

    private static void ValidateRescoreUpdate(ArticleRescoreUpdate update)
    {
        if (update.Id <= 0) throw new ArgumentOutOfRangeException(nameof(update.Id));
        if (update.ScoreStatus is not (ArticleScoreStatuses.Scored or ArticleScoreStatuses.Uncertain or ArticleScoreStatuses.Unscored))
            throw new ArgumentException("score_status is unsupported.", nameof(update));
        if (update.LegacyScore is { } legacy && (!double.IsFinite(legacy) || legacy is < 0 or > 100))
            throw new ArgumentOutOfRangeException(nameof(update.LegacyScore));
        foreach (var value in new[] { update.ScoreBase, update.Score })
        {
            if (value is { } score && (!double.IsFinite(score) || score is < 0 or > 100))
                throw new ArgumentOutOfRangeException(nameof(update), "Rescored values must be between 0 and 100.");
        }
        if (update.ScoreStatus is ArticleScoreStatuses.Scored or ArticleScoreStatuses.Uncertain)
        {
            if (update.ScoreBase is null || update.Score is null || update.ScoreMethodVersion is null or <= 0
                || update.ScoreAssessedAt is null)
            {
                throw new ArgumentException("A completed rescore requires score, version, and assessment time.", nameof(update));
            }
        }
        else if (update.ScoreBase is not null || update.Score is not null || update.ScoreMethodVersion is not null
            || update.ScoreAssessedAt is not null || update.IsBubbled)
        {
            throw new ArgumentException("An unscored result cannot assert a new-method score or band.", nameof(update));
        }
        if (update.ScoreDetailsJson is { Length: > 16_384 })
            throw new ArgumentOutOfRangeException(nameof(update.ScoreDetailsJson), "Article score details must be 16 KiB or smaller.");
    }

    private static string? ReadString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private static DateTime? ReadDateTime(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : DateTime.SpecifyKind(reader.GetDateTime(ordinal), DateTimeKind.Unspecified);

    private static string FormatDate(DateTime value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);

    private sealed record ArticleHeader(
        int Id,
        string? Title,
        string? Link,
        string? Source,
        DateTime? PublishedDate,
        string? Category,
        string? Summary,
        string? StoryGroup);
}
