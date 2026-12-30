using System.Globalization;
using System.Text.Json;
using NocIfc.Domain.Threat;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteThreatArticleStoreTests
{
    [Fact]
    public async Task PagesArticlesSearchesAndReturnsDetailWithKeywordWeights()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-threat-articles-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            var now = DateTime.UtcNow;
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = """
                    CREATE TABLE articles (
                        id INTEGER PRIMARY KEY, title TEXT, link TEXT, summary TEXT,
                        published_date DATETIME, source TEXT, score REAL, category TEXT,
                        keywords_found TEXT, is_bubbled INTEGER, story_group TEXT,
                        human_feedback INTEGER, full_content TEXT, ai_bluf TEXT,
                        is_pinned INTEGER, ingested_at DATETIME, enrichment_status TEXT,
                        enrichment_attempts INTEGER, last_enrichment_error TEXT, last_enriched_at DATETIME,
                        score_base REAL, manual_score_boost INTEGER NOT NULL DEFAULT 0,
                        legacy_score REAL, score_status TEXT NOT NULL DEFAULT 'scored',
                        score_method_version INTEGER, score_assessed_at DATETIME, score_details_json TEXT
                    );
                    CREATE TABLE keywords (id INTEGER PRIMARY KEY, word TEXT, weight INTEGER);
                    """;
                await setup.ExecuteNonQueryAsync();
                await InsertArticleAsync(connection, 1, "Router outage report", "Router service is disrupted", 90, "Infrastructure", false,
                    ["Router", "CVE-2026-0001"], now.AddHours(-1));
                await InsertArticleAsync(connection, 2, "Pinned low report", "Other details", 20, "Cyber", true,
                    ["malware"], now.AddHours(-2));
                await InsertArticleAsync(connection, 3, "Low priority story", "No matching term", 10, "Infrastructure", false,
                    [], now.AddHours(-3));
                await InsertArticleAsync(connection, 4, "Pinned router report", "Router bulletin", 70, "Infrastructure", true,
                    ["router"], now.AddHours(-4));
                await InsertArticleAsync(connection, 7, "Score boundary 39", "Boundary article", 39, "Infrastructure", false, [], now.AddMinutes(-7));
                await InsertArticleAsync(connection, 8, "Score boundary 40", "Boundary article", 40, "Infrastructure", false, [], now.AddMinutes(-8));
                await InsertArticleAsync(connection, 9, "Score boundary 49", "Boundary article", 49, "Infrastructure", false, [], now.AddMinutes(-9));
                await InsertArticleAsync(connection, 10, "Score boundary 50", "Boundary article", 50, "Infrastructure", false, [], now.AddMinutes(-10));
                await InsertArticleAsync(connection, 11, "Score boundary 79", "Boundary article", 79, "Infrastructure", false, [], now.AddMinutes(-11));
                await InsertArticleAsync(connection, 12, "Score boundary 80", "Boundary article", 80, "Infrastructure", false, [], now.AddMinutes(-12));
                await using var insertUnscored = connection.CreateCommand();
                insertUnscored.CommandText = """
                    INSERT INTO articles (id, title, link, score_status)
                    VALUES (5, 'Unscored advisory', 'https://example.test/5', 'unscored');
                    INSERT INTO articles (id, title, link, published_date, source, score, category, legacy_score, score_status)
                    VALUES (6, 'Legacy high article', 'https://example.test/6', $published, 'Old feed', 99, 'Legacy', 99, 'legacy');
                    """;
                insertUnscored.Parameters.AddWithValue("$published", now.AddMinutes(-5).ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture));
                await insertUnscored.ExecuteNonQueryAsync();
                await using var keywordSetup = connection.CreateCommand();
                keywordSetup.CommandText = "INSERT INTO keywords VALUES (1, 'router', 5), (2, 'cve-2026-0001', 12)";
                await keywordSetup.ExecuteNonQueryAsync();
            }

            var store = new SqliteThreatArticleStore(connections);
            var live = await store.GetPageAsync("live", "All", 1, 10, null, 0, CancellationToken.None);
            Assert.Equal(4, live.Total);
            Assert.Equal(1, live.TotalPages);
            Assert.Equal(new[] { 1, 10, 11, 12 }, live.Items.Select(article => article.Id).Order());
            Assert.DoesNotContain("human_feedback", JsonSerializer.Serialize(live.Items[0]), StringComparison.Ordinal);

            var search = await store.GetPageAsync("search", "Infrastructure", 1, 5, "router", 50, CancellationToken.None);
            Assert.Equal(2, search.Total);
            Assert.Equal(new[] { 1, 4 }, search.Items.Select(article => article.Id));

            var reportSearch = await store.SearchArticlesAsync(
                now.AddHours(-2.5), ["router", "boundary"], 30, CancellationToken.None);
            Assert.Equal(new[] { 7, 8, 9, 10, 11, 12, 1 }, reportSearch.Select(article => article.Id));

            var low = await store.GetPageAsync("low", "All", 9, 5, null, 0, CancellationToken.None);
            Assert.Equal(4, low.Total);
            Assert.Equal(1, low.Page);
            Assert.Equal(new[] { 3, 7, 8, 9 }, low.Items.Select(article => article.Id).Order());
            var unscored = await store.GetPageAsync("unscored", "All", 1, 10, null, 0, CancellationToken.None);
            Assert.Equal(new[] { 5, 6 }, unscored.Items.Select(article => article.Id).Order());
            Assert.Equal(ArticleScoreStatuses.Unscored, unscored.Items.Single(article => article.Id == 5).ScoreAssessment?.Status);
            Assert.Equal(ArticleScoreStatuses.Legacy, unscored.Items.Single(article => article.Id == 6).ScoreAssessment?.Status);
            Assert.Equal(99, unscored.Items.Single(article => article.Id == 6).ScoreAssessment?.LegacyScore);
            Assert.Null(unscored.Items.Single(article => article.Id == 5).Score);

            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await InsertArticleAsync(connection, 13, "Literal 100%_marker", "Special search token", 30,
                    "Cyber", false, [], now.AddMinutes(-1));
                await InsertArticleAsync(connection, 14, "Future marker", "Not yet published", 30,
                    "Cyber", false, [], now.AddMinutes(1));
            }

            var escapedLikeSearch = await store.SearchArticlesAsync(
                now.AddHours(-2.5), ["100%_marker"], 10, CancellationToken.None);
            Assert.Equal(13, Assert.Single(escapedLikeSearch).Id);
            Assert.Equal(14, Assert.Single(await store.GetByIdsAsync([14], CancellationToken.None)).Id);
            Assert.Empty(await store.SearchArticlesAsync(
                now.AddMinutes(-1), ["Future marker"], 10, CancellationToken.None));

            var detail = Assert.IsType<NocIfc.Domain.Threat.ThreatArticleDetail>(
                await store.GetDetailAsync(1, CancellationToken.None));
            Assert.Equal(17, detail.TotalKeywordScore);
            Assert.Equal(new[] { ("Router", 5), ("CVE-2026-0001", 12) },
                detail.KeywordsWithWeights.Select(keyword => (keyword.Word, keyword.Weight)));
            Assert.Null(await store.GetDetailAsync(999, CancellationToken.None));

            var selected = await store.GetByIdsAsync([4, 1, 999, 4], CancellationToken.None);
            Assert.Equal(new[] { 1, 4 }, selected.Select(article => article.Id));
            Assert.Empty(await store.GetByIdsAsync([], CancellationToken.None));
            Assert.True(await store.SaveAiBlufAsync(1, "Generated BLUF", CancellationToken.None));
            Assert.False(await store.SaveAiBlufAsync(999, "Missing article", CancellationToken.None));
            Assert.Equal("Generated BLUF", Assert.Single(await store.GetByIdsAsync([1], CancellationToken.None)).AiBluf);

            await store.TogglePinAsync(4, CancellationToken.None);
            await store.BoostScoreAsync(1, 20, CancellationToken.None);
            var pinned = await store.GetPinnedAsync(CancellationToken.None);
            Assert.Equal(new[] { 2 }, pinned.Select(article => article.Id));
            var liveArticles = await store.GetLiveAsync(15, now.AddDays(-1), CancellationToken.None);
            Assert.Equal(new[] { 1, 4, 10, 11, 12 }, liveArticles.Select(article => article.Id).Order());
            Assert.Equal(100d, liveArticles[0].Score);
            Assert.Equal(20, liveArticles[0].ScoreAssessment?.ManualScoreBoost);
            Assert.Contains(liveArticles[0].ScoreAssessment!.Factors, factor => factor.Name == ArticleScoreFactorNames.ManualBoost);
            var internalRiskArticles = await store.GetRecentForInternalRiskAsync(10, now.AddHours(-2.5), CancellationToken.None);
            Assert.Equal(new[] { 1, 8, 9, 10, 11, 12 }, internalRiskArticles.Select(article => article.Id).Order());
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    private static async Task InsertArticleAsync(
        Microsoft.Data.Sqlite.SqliteConnection connection,
        int id,
        string title,
        string summary,
        int score,
        string category,
        bool pinned,
        IReadOnlyList<string> keywords,
        DateTime publishedDate)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO articles (
                id, title, link, summary, published_date, source, score, category,
                keywords_found, is_bubbled, story_group, human_feedback, full_content,
                ai_bluf, is_pinned, ingested_at, enrichment_status, enrichment_attempts,
                last_enrichment_error, last_enriched_at, score_base, score_status,
                score_method_version, score_assessed_at
            ) VALUES (
                $id, $title, $link, $summary, $published_date, 'Test Source', $score, $category,
                $keywords, 0, NULL, 4, 'Full content', 'BLUF', $is_pinned,
                $published_date, 'complete', 1, NULL, $published_date, $score, 'scored', 2, $published_date
            )
            """;
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$title", title);
        command.Parameters.AddWithValue("$link", $"https://example.test/article/{id}");
        command.Parameters.AddWithValue("$summary", summary);
        command.Parameters.AddWithValue("$published_date", publishedDate.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("$score", score);
        command.Parameters.AddWithValue("$category", category);
        command.Parameters.AddWithValue("$keywords", JsonSerializer.Serialize(keywords));
        command.Parameters.AddWithValue("$is_pinned", pinned);
        await command.ExecuteNonQueryAsync();
    }
}
