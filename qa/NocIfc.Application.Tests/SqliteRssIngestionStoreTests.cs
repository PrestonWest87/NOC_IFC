using System.Globalization;
using NocIfc.Application.Features.Threat;
using NocIfc.Domain.Threat;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteRssIngestionStoreTests
{
    [Fact]
    public async Task InsertsIndicatorsAndGroupsRelatedStoriesWithoutDeletingTheirArticles()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-rss-ingestion-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = """
                    CREATE TABLE articles (
                        id INTEGER PRIMARY KEY, title TEXT, link TEXT UNIQUE, summary TEXT, published_date DATETIME,
                        source TEXT, score REAL, category TEXT, keywords_found TEXT, is_bubbled INTEGER,
                        story_group TEXT, full_content TEXT, ai_bluf TEXT, is_pinned INTEGER,
                        ingested_at DATETIME, enrichment_status TEXT, enrichment_attempts INTEGER,
                        last_enrichment_error TEXT, last_enriched_at DATETIME,
                        score_base REAL, manual_score_boost INTEGER NOT NULL DEFAULT 0,
                        legacy_score REAL, score_status TEXT NOT NULL DEFAULT 'legacy',
                        score_method_version INTEGER, score_assessed_at DATETIME, score_details_json TEXT
                    );
                    CREATE TABLE extracted_iocs (
                        id INTEGER PRIMARY KEY, article_id INTEGER, indicator_type TEXT,
                        indicator_value TEXT, context TEXT, detected_at DATETIME
                    );
                    """;
                await setup.ExecuteNonQueryAsync();
            }

            var now = DateTime.UtcNow.Date.AddDays(-4).AddHours(12);
            var original = Article(
                "Ransomware attack disrupts utility control systems",
                "https://source.example.test/1", now,
                [new RssArticleIoc("Taxonomy", "CVE", "CVE-2026-1234", "...incident context...")]);
            var duplicateLink = Article("Different title", original.Link, now.AddMinutes(1), []);
            var similarTitle = Article(
                "Ransomware attack disrupts utility control system",
                "https://source.example.test/2", now.AddMinutes(2), []);
            var longTitle = new string('x', 4_097);
            var longTitleFirst = Article(longTitle, "https://source.example.test/3", now.AddMinutes(3), []);
            var longTitleSecond = Article(longTitle, "https://source.example.test/4", now.AddMinutes(4), []);
            var longSimilarTitle = new string('y', 200);
            var longSimilarFirst = Article(longSimilarTitle + "a", "https://source.example.test/5", now.AddMinutes(5), []);
            var longSimilarSecond = Article(longSimilarTitle + "b", "https://source.example.test/6", now.AddMinutes(6), []);
            var oldCveArticle = Article("Older vendor advisory", "https://source.example.test/7", now.AddDays(-2), [],
                "CVE-2026-5555 affects a deployed product");
            var recentCveArticle = Article("Utility event report", "https://source.example.test/8", now, [],
                "CVE-2026-5555 is being exploited", "Physical Security & Crime");
            var titleBase = new string('x', 100);
            var titleAtNinetyPercent = Article(titleBase, "https://source.example.test/9", now.AddMinutes(7), []);
            var belowBase = Article(new string('a', 100), "https://source.example.test/10", now.AddMinutes(8), [], "", "Physical Security & Crime");
            var titleJustBelowNinety = Article(new string('a', 89) + new string('b', 11), "https://source.example.test/11", now.AddMinutes(9), [], "", "Physical Security & Crime");
            var titleRatioBoundary = Article(new string('x', 90) + new string('y', 10), "https://source.example.test/12", now.AddMinutes(10), []);
            var repeatedEventTitle = "Utility operations resume after outage";
            var firstRepeatedEvent = Article(repeatedEventTitle, "https://source.example.test/13", now.AddMinutes(11), []);
            var firstRepeatedEventCopy = Article(repeatedEventTitle, "https://source.example.test/14", now.AddMinutes(12), []);
            var secondRepeatedEvent = Article(repeatedEventTitle, "https://source.example.test/15", now.AddDays(2).AddMinutes(11), []);
            var secondRepeatedEventCopy = Article(repeatedEventTitle, "https://source.example.test/16", now.AddDays(2).AddMinutes(12), []);
            var store = new SqliteRssIngestionStore(connections);

            var inserted = await store.InsertArticlesAsync(
                [original, duplicateLink, similarTitle, longTitleFirst, longTitleSecond,
                    longSimilarFirst, longSimilarSecond, oldCveArticle, recentCveArticle,
                    titleAtNinetyPercent, belowBase, titleJustBelowNinety, titleRatioBoundary,
                    firstRepeatedEvent, firstRepeatedEventCopy, secondRepeatedEvent, secondRepeatedEventCopy], CancellationToken.None);

            Assert.Equal(16, inserted);
            var knownLinks = await store.GetRecentLinksAsync(now.AddDays(-7), CancellationToken.None);
            Assert.Equal(16, knownLinks.Count);
            Assert.Equal(6, await store.AssignStoryGroupsAsync(now.AddDays(-30), CancellationToken.None));
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var count = connection.CreateCommand();
                count.CommandText = "SELECT COUNT(*) FROM articles";
                Assert.Equal(16L, await count.ExecuteScalarAsync());
                await using var groups = connection.CreateCommand();
                groups.CommandText = "SELECT story_group FROM articles WHERE id IN (1, 2) ORDER BY id";
                await using var groupReader = await groups.ExecuteReaderAsync();
                Assert.True(await groupReader.ReadAsync());
                var firstStoryGroup = groupReader.GetString(0);
                Assert.True(await groupReader.ReadAsync());
                Assert.Equal(firstStoryGroup, groupReader.GetString(0));
                Assert.Equal(64, firstStoryGroup.Length);
                await groupReader.DisposeAsync();
                await using var longTitleGroups = connection.CreateCommand();
                longTitleGroups.CommandText = "SELECT COUNT(DISTINCT story_group) FROM articles WHERE id IN (3, 4)";
                Assert.Equal(1L, await longTitleGroups.ExecuteScalarAsync());
                await using var longSimilar = connection.CreateCommand();
                longSimilar.CommandText = "SELECT COUNT(*) FROM articles WHERE id IN (5, 6) AND story_group IS NOT NULL";
                Assert.Equal(0L, await longSimilar.ExecuteScalarAsync());
                await using var sharedCve = connection.CreateCommand();
                sharedCve.CommandText = "SELECT COUNT(DISTINCT story_group) FROM articles WHERE id IN (7, 8)";
                Assert.Equal(1L, await sharedCve.ExecuteScalarAsync());
                await using var exactTitleRatio = connection.CreateCommand();
                exactTitleRatio.CommandText = "SELECT COUNT(DISTINCT story_group) FROM articles WHERE id IN (9, 12)";
                Assert.Equal(1L, await exactTitleRatio.ExecuteScalarAsync());
                await using var belowTitleRatio = connection.CreateCommand();
                belowTitleRatio.CommandText = "SELECT COUNT(*) FROM articles WHERE id IN (10, 11) AND story_group IS NOT NULL";
                Assert.Equal(0L, await belowTitleRatio.ExecuteScalarAsync());
                await using var repeatedTitleGroups = connection.CreateCommand();
                repeatedTitleGroups.CommandText = "SELECT COUNT(DISTINCT story_group) FROM articles WHERE id BETWEEN 13 AND 16";
                Assert.Equal(2L, await repeatedTitleGroups.ExecuteScalarAsync());
                await using var firstRepeatedTitle = connection.CreateCommand();
                firstRepeatedTitle.CommandText = "SELECT COUNT(DISTINCT story_group) FROM articles WHERE id IN (13, 14)";
                Assert.Equal(1L, await firstRepeatedTitle.ExecuteScalarAsync());
                await using var secondRepeatedTitle = connection.CreateCommand();
                secondRepeatedTitle.CommandText = "SELECT COUNT(DISTINCT story_group) FROM articles WHERE id IN (15, 16)";
                Assert.Equal(1L, await secondRepeatedTitle.ExecuteScalarAsync());
                await using var iocCount = connection.CreateCommand();
                iocCount.CommandText = "SELECT COUNT(*) FROM extracted_iocs";
                Assert.Equal(1L, await iocCount.ExecuteScalarAsync());
                await using var stored = connection.CreateCommand();
                stored.CommandText = "SELECT enrichment_status, is_bubbled, keywords_found, score_base, manual_score_boost, score_status, score_method_version, score_details_json FROM articles LIMIT 1";
                await using var reader = await stored.ExecuteReaderAsync();
                Assert.True(await reader.ReadAsync());
                Assert.Equal("pending", reader.GetString(0));
                Assert.True(reader.GetBoolean(1));
                Assert.Equal("[\"cve\"]", reader.GetString(2));
                Assert.Equal(90d, reader.GetDouble(3));
                Assert.Equal(0, reader.GetInt32(4));
                Assert.Equal(ArticleScoreStatuses.Scored, reader.GetString(5));
                Assert.Equal(ArticleScorer.MethodVersion, reader.GetInt32(6));
                Assert.False(reader.IsDBNull(7));
            }
            Assert.Equal(6, await store.AssignStoryGroupsAsync(now.AddDays(-30), CancellationToken.None));
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    [Fact]
    public async Task BoundsFuzzyTitleComparisonsForLargeRecentBuckets()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-rss-ingestion-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = """
                    CREATE TABLE articles (
                        id INTEGER PRIMARY KEY, title TEXT, link TEXT UNIQUE, summary TEXT, published_date DATETIME,
                        source TEXT, score REAL, category TEXT, keywords_found TEXT, is_bubbled INTEGER,
                        story_group TEXT, full_content TEXT, ai_bluf TEXT, is_pinned INTEGER,
                        ingested_at DATETIME, enrichment_status TEXT, enrichment_attempts INTEGER,
                        last_enrichment_error TEXT, last_enriched_at DATETIME,
                        score_base REAL, manual_score_boost INTEGER NOT NULL DEFAULT 0,
                        legacy_score REAL, score_status TEXT NOT NULL DEFAULT 'legacy',
                        score_method_version INTEGER, score_assessed_at DATETIME, score_details_json TEXT
                    );
                    CREATE TABLE extracted_iocs (
                        id INTEGER PRIMARY KEY, article_id INTEGER, indicator_type TEXT,
                        indicator_value TEXT, context TEXT, detected_at DATETIME
                    );
                    """;
                await setup.ExecuteNonQueryAsync();
            }

            var now = DateTime.UtcNow.Date.AddDays(-1).AddHours(12);
            string Permutation(int seed)
            {
                var characters = Enumerable.Range(0, 128).Select(index => (char)(0xE000 + index)).ToArray();
                var random = new Random(seed);
                for (var index = characters.Length - 1; index > 0; index--)
                {
                    var other = random.Next(index + 1);
                    (characters[index], characters[other]) = (characters[other], characters[index]);
                }
                return new string(characters);
            }

            var similarBase = Permutation(10_000);
            var titles = Enumerable.Range(1_000, 62).Select(Permutation)
                .Concat([similarBase[..^1] + '\uE080', similarBase[..^1] + '\uE081'])
                .ToArray();
            var articles = titles.Select((title, index) => Article(
                title, $"https://source.example.test/{index}", now.AddSeconds(index), [])).ToArray();
            var store = new SqliteRssIngestionStore(connections);

            Assert.Equal(64, await store.InsertArticlesAsync(articles, CancellationToken.None));
            Assert.Equal(0, await store.AssignStoryGroupsAsync(now.AddHours(-24), CancellationToken.None));
            await using var verify = connections.Create();
            await verify.OpenAsync();
            await using var count = verify.CreateCommand();
            count.CommandText = "SELECT COUNT(*) FROM articles";
            Assert.Equal(64L, await count.ExecuteScalarAsync());
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    private static RssArticleIngestCandidate Article(
        string title,
        string link,
        DateTime publishedAt,
        IReadOnlyList<RssArticleIoc> iocs,
        string? summary = null,
        string category = "Cyber: Malware & Threats") => new(
        title,
        link,
        summary ?? "Ransomware attack summary",
        "Threat Feed",
        publishedAt,
        category,
        ["cve"],
        iocs,
        new ArticleScoreAssessment(90, 0, null, ArticleScoreBands.Critical, ArticleScoreStatuses.Scored,
            ArticleScoreConfidenceLevels.High, "unknown", ArticleScorer.MethodVersion, publishedAt, [], ["source.example.test"]));
}
