using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Threat;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteArticleRescoreStoreTests
{
    [Fact]
    public async Task AppliesOneBoundedBatchAndPreservesLegacyBoostPinsGroupsAndArticleContent()
    {
        var path = Path.Combine(Path.GetTempPath(), $"nocifc-rescore-store-{Guid.NewGuid():N}.sqlite");
        using (File.Create(path)) { }
        try
        {
            DatabaseMigrator.Migrate(path);
            Execute(path, """
                INSERT INTO articles(id,title,link,summary,published_date,source,score,category,keywords_found,is_pinned,story_group,manual_score_boost)
                VALUES
                    (1,'Utility firewall advisory','https://publisher.example/1','Summary','2026-12-01 10:00:00.000000','Old Feed',80,'Cyber: Exploits & Vulns','["old-keyword"]',1,'existing-group',15),
                    (2,'Historical report','https://publisher.example/2','Old summary','2026-12-01 11:00:00.000000','Old Feed',90,'General','["keep"]',0,NULL,0);
                UPDATE articles SET legacy_score = 76 WHERE id = 2;
                """);
            var store = new SqliteRssIngestionStore(new SqliteConnectionFactory($"sqlite:///{path}"));
            var candidates = await store.GetRescoreBatchAsync(0, 2, 100, CancellationToken.None);
            Assert.Equal(new[] { 1, 2 }, candidates.Select(row => row.Id));
            Assert.True(candidates[0].IsPinned);

            var assessedAt = new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc);
            var details = "{\"confidence\":\"medium\",\"sourceQuality\":\"unknown\",\"methodVersion\":2,\"publisherHosts\":[],\"factors\":[]}";
            await store.ApplyRescoreBatchAsync(
            [
                new ArticleRescoreUpdate(1, 70, 85, 80, "scored", 2, assessedAt, details, true),
                new ArticleRescoreUpdate(2, 40, 40, 90, "scored", 2, assessedAt, details, false),
            ], CancellationToken.None);

            Assert.Equal(0, (await store.GetRescoreCountsAsync(2, CancellationToken.None)).CandidateCount);
            Assert.Equal(80d, (double)Scalar(path, "SELECT legacy_score FROM articles WHERE id = 1")!);
            Assert.Equal(70d, (double)Scalar(path, "SELECT score_base FROM articles WHERE id = 1")!);
            Assert.Equal(85d, (double)Scalar(path, "SELECT score FROM articles WHERE id = 1")!);
            Assert.Equal(15L, Scalar(path, "SELECT manual_score_boost FROM articles WHERE id = 1"));
            Assert.Equal("2026-12-01 10:00:00.000000", Scalar(path, "SELECT published_date FROM articles WHERE id = 1"));
            Assert.Equal("https://publisher.example/1|Summary|Cyber: Exploits & Vulns",
                Scalar(path, "SELECT link || '|' || summary || '|' || category FROM articles WHERE id = 1"));
            Assert.Equal("scored|2|1|existing-group|Utility firewall advisory|Old Feed|[\"old-keyword\"]",
                Scalar(path, "SELECT score_status || '|' || score_method_version || '|' || is_pinned || '|' || story_group || '|' || title || '|' || source || '|' || keywords_found FROM articles WHERE id = 1"));
            Assert.Equal(76d, (double)Scalar(path, "SELECT legacy_score FROM articles WHERE id = 2")!);

            var invalid = new ArticleRescoreUpdate(3, 101, 101, null, "scored", 2, assessedAt, details, true);
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => store.ApplyRescoreBatchAsync(
                [invalid], CancellationToken.None));
            Assert.Equal(2L, Scalar(path, "SELECT count(*) FROM articles"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static void Execute(string path, string sql)
    {
        using var connection = new SqliteConnection($"Data Source={path};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static object? Scalar(string path, string sql)
    {
        using var connection = new SqliteConnection($"Data Source={path};Mode=ReadOnly;Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }
}
