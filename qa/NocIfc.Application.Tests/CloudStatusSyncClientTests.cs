using System.Globalization;
using System.Net;
using System.Text;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Threat;
using NocIfc.Infrastructure.Integrations.Threat;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class CloudStatusSyncClientTests
{
    private const string AwsUrl = "https://status.aws.amazon.com/rss/all.rss";
    private const string GoogleUrl = "https://status.cloud.google.com/en/feed.atom";
    private const string AzureUrl = "https://azurestatuscdn.azureedge.net/en-us/status/feed/";
    private const string MicrosoftUrl = "https://status.cloud.microsoft/api/feed/mac";
    private const string SapUrl = "https://sap.example.test/feed?token=tenant";

    [Fact]
    public async Task FetchesFiltersAndReconcilesProviderIncidentsAndMicrosoftFreshness()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-cloud-sync-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = """
                    CREATE TABLE cloud_outages (
                        id INTEGER PRIMARY KEY, provider TEXT, service TEXT, title TEXT, description TEXT,
                        link TEXT, is_resolved INTEGER, updated_at DATETIME, external_id TEXT, status_code TEXT, is_maintenance INTEGER NOT NULL DEFAULT 0, window_start DATETIME, window_end DATETIME
                    );
                    CREATE UNIQUE INDEX uq_cloud_outages_provider_external_id ON cloud_outages(provider, external_id);
                    CREATE TABLE microsoft_365_status_state (
                        id INTEGER PRIMARY KEY, last_attempt_at DATETIME, last_success_at DATETIME,
                        last_duration_ms INTEGER, last_http_status INTEGER, last_error TEXT
                    );
                    """;
                await setup.ExecuteNonQueryAsync();
            }

            var published = DateTimeOffset.UtcNow.ToString("r", CultureInfo.InvariantCulture);
            var awsPublishedAt = DateTimeOffset.UtcNow.AddMinutes(-1);
            var awsPdtPublished = awsPublishedAt.ToOffset(TimeSpan.FromHours(-7))
                .ToString("ddd, dd MMM yyyy HH:mm:ss 'PDT'", CultureInfo.InvariantCulture);
            var awsPstPublished = awsPublishedAt.ToOffset(TimeSpan.FromHours(-8))
                .ToString("ddd, dd MMM yyyy HH:mm:ss 'PST'", CultureInfo.InvariantCulture);
            var awsPublishedUtc = awsPublishedAt.UtcDateTime;
            var expectedAwsPublished = DateTime.SpecifyKind(
                awsPublishedUtc.AddTicks(-(awsPublishedUtc.Ticks % TimeSpan.TicksPerSecond)),
                DateTimeKind.Unspecified);
            var awsGuid = $"https://status.aws.amazon.com/#ec2-us-east-1_{awsPublishedAt.ToUnixTimeSeconds()}";
            var awsFeed = $"""
                <rss><channel>
                  <item><title>Amazon EC2 - API outage</title><link>https://aws.example.test/1</link><description>We are investigating elevated API errors.</description><pubDate>{awsPdtPublished}</pubDate><guid isPermaLink="false">{awsGuid}</guid></item>
                  <item><title>AWS - Scheduled maintenance us-east-1</title><description>THIS IS A SCHEDULED EVENT Jan 5 , 2099 , 02:00 - 04:00 UTC</description><pubDate>{awsPdtPublished}</pubDate></item>
                  <item><title>AWS - Singapore outage</title><description>Regional incident</description><pubDate>{awsPdtPublished}</pubDate></item>
                  <item><title>AWS - Global service event</title><description>Impact across all regions</description><pubDate>{awsPdtPublished}</pubDate><guid>aws-global-1</guid></item>
                  <item><title>AWS - North America incident</title><description>North America regional event</description><pubDate>{awsPdtPublished}</pubDate><guid>aws-north-america-1</guid></item>
                </channel></rss>
                """;
            var googleFeed = $"""
                <rss><channel>
                  <item><title>Cloud SQL - Elevated latency us-central1</title><description>Elevated latency in the US-central region.</description><pubDate>{published}</pubDate></item>
                  <item><title>Cloud SQL - Frankfurt latency europe-west1</title><description>Regional incident.</description><pubDate>{published}</pubDate></item>
                </channel></rss>
                """;
            var azureFeed = $"""
                <rss><channel>
                  <item><title>Azure SQL - Elevated latency eastus2</title><description>Elevated latency in the East US region.</description><pubDate>{published}</pubDate></item>
                  <item><title>Azure SQL - Europe issue westeurope</title><description>Regional incident.</description><pubDate>{published}</pubDate></item>
                </channel></rss>
                """;
            var microsoftFeed = $"""
                <rss><channel>
                  <item><title>Exchange Online service degradation</title><link>https://m365.example.test/1</link><description>&lt;p&gt;Service is degraded in us-east-1&lt;/p&gt;</description><pubDate>{published}</pubDate><guid>m365-incident-1</guid><status>Investigating</status></item>
                  <item><title>Teams global service event</title><link>https://m365.example.test/2</link><description>Service issue without a regional scope.</description><pubDate>{published}</pubDate><guid>m365-global-2</guid><status>Investigating</status></item>
                </channel></rss>
                """;
            // Tenant-specific feeds still require explicit US location evidence like every other provider.
            var sapFeed = $"""
                <rss><channel>
                  <item><title>SAP S/4HANA Cloud - Degraded performance</title><description>US-East data center</description><pubDate>{published}</pubDate></item>
                  <item><title>SAP S/4HANA Cloud - Frankfurt issue</title><description>Frankfurt data center</description><pubDate>{published}</pubDate></item>
                </channel></rss>
                """;
            var handler = new FeedHandler(awsFeed, microsoftFeed, sapFeed, googleFeed, azureFeed);
            using var httpClient = new HttpClient(handler);
            var client = new CloudStatusSyncClient(httpClient, new SqliteCloudStatusSyncStore(connections), new SapSettings(SapUrl));

            var first = await client.SyncAsync(CancellationToken.None);

            // Maintenance is kept (flagged, with its window) instead of filtered out.
            Assert.Equal(6, first.AddedCount);
            Assert.Equal(0, first.ResolvedCount);
            Assert.Equal(7, first.FilteredCount);
            Assert.Equal(0, first.OutOfScopeRowsRemovedCount);
            Assert.Equal(0, first.DuplicatesRemovedCount);
            Assert.Empty(first.FailedProviders);
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var outages = connection.CreateCommand();
                outages.CommandText = "SELECT provider, service, description, is_resolved, external_id, status_code, is_maintenance, window_start, window_end, updated_at FROM cloud_outages ORDER BY provider, id";
                await using var reader = await outages.ExecuteReaderAsync();
                Assert.True(await reader.ReadAsync());
                Assert.Equal("AWS", reader.GetString(0));
                Assert.Equal("Amazon EC2 [US-East (N. Virginia)]", reader.GetString(1));
                Assert.False(reader.GetBoolean(3));
                Assert.Equal(awsGuid, reader.GetString(4));
                Assert.Equal("", reader.GetString(5));
                Assert.False(reader.GetBoolean(6));
                Assert.Equal(expectedAwsPublished, reader.GetDateTime(9));
                Assert.True(await reader.ReadAsync());
                Assert.Equal("AWS", reader.GetString(0));
                Assert.False(reader.GetBoolean(3));
                Assert.True(reader.GetBoolean(6));
                Assert.Equal(new DateTime(2099, 1, 5, 2, 0, 0), reader.GetDateTime(7));
                Assert.Equal(new DateTime(2099, 1, 5, 4, 0, 0), reader.GetDateTime(8));
                Assert.True(await reader.ReadAsync());
                Assert.Equal("Azure", reader.GetString(0));
                Assert.Equal("Azure SQL [US-East (Virginia)]", reader.GetString(1));
                Assert.True(await reader.ReadAsync());
                Assert.Equal("Google Cloud", reader.GetString(0));
                Assert.Equal("Cloud SQL [US-Central (Iowa)]", reader.GetString(1));
                Assert.True(await reader.ReadAsync());
                Assert.Equal("Microsoft 365", reader.GetString(0));
                Assert.Equal("Microsoft 365 Service Health", reader.GetString(1));
                Assert.Equal("Service is degraded in us-east-1", reader.GetString(2));
                Assert.False(reader.GetBoolean(3));
                Assert.Equal("m365-incident-1", reader.GetString(4));
                Assert.Equal("investigating", reader.GetString(5));
                Assert.True(await reader.ReadAsync());
                Assert.Equal("SAP", reader.GetString(0));
                Assert.Equal("SAP S/4HANA Cloud [US Region]", reader.GetString(1));
                Assert.False(reader.GetBoolean(3));
                Assert.False(await reader.ReadAsync());
            }

            var second = await client.SyncAsync(CancellationToken.None);
            Assert.Equal(0, second.AddedCount);
            Assert.Equal(0, second.ResolvedCount);

            // AWS retroactively changes the same RSS item when it is resolved. Its guid must update
            // the existing row even when the title changes and the feed uses the other Pacific offset.
            handler.AwsFeed = $"""
                <rss><channel>
                  <item><title>Amazon EC2 - API outage [Resolved] us-east-1</title><link>https://aws.example.test/1</link><description>The issue has been resolved.</description><pubDate>{awsPstPublished}</pubDate><guid isPermaLink="false">{awsGuid}</guid></item>
                </channel></rss>
                """;
            var awsResolved = await client.SyncAsync(CancellationToken.None);
            Assert.Equal(0, awsResolved.AddedCount);
            Assert.Equal(1, awsResolved.ResolvedCount);
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var incident = connection.CreateCommand();
                incident.CommandText = "SELECT is_resolved, title, description, updated_at FROM cloud_outages WHERE provider='AWS' AND external_id=$id";
                incident.Parameters.AddWithValue("$id", awsGuid);
                await using var reader = await incident.ExecuteReaderAsync();
                Assert.True(await reader.ReadAsync());
                Assert.True(reader.GetBoolean(0));
                Assert.Equal("Amazon EC2 - API outage [Resolved] us-east-1", reader.GetString(1));
                Assert.Equal("The issue has been resolved.", reader.GetString(2));
                Assert.Equal(expectedAwsPublished, reader.GetDateTime(3));
                Assert.False(await reader.ReadAsync());
            }

            handler.MicrosoftFeed = $"""
                <rss><channel>
                  <item><title>Exchange Online service restored</title><link>https://m365.example.test/1</link><description>Service restored in us-east-1</description><pubDate>{DateTimeOffset.UtcNow.AddMinutes(1).ToString("r", CultureInfo.InvariantCulture)}</pubDate><guid>m365-incident-1</guid><status>ServiceOperational</status></item>
                </channel></rss>
                """;
            var resolved = await client.SyncAsync(CancellationToken.None);
            Assert.Equal(0, resolved.AddedCount);
            Assert.Equal(1, resolved.ResolvedCount);
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using (var incident = connection.CreateCommand())
                {
                    incident.CommandText = "SELECT is_resolved, status_code FROM cloud_outages WHERE provider='Microsoft 365' AND external_id='m365-incident-1'";
                    await using var reader = await incident.ExecuteReaderAsync();
                    Assert.True(await reader.ReadAsync());
                    Assert.True(reader.GetBoolean(0));
                    Assert.Equal("serviceoperational", reader.GetString(1));
                }
                await using var state = connection.CreateCommand();
                state.CommandText = "SELECT last_attempt_at, last_success_at, last_http_status, last_error FROM microsoft_365_status_state WHERE id=1";
                await using var stateReader = await state.ExecuteReaderAsync();
                Assert.True(await stateReader.ReadAsync());
                Assert.False(stateReader.IsDBNull(0));
                Assert.False(stateReader.IsDBNull(1));
                Assert.Equal(200, stateReader.GetInt32(2));
                Assert.True(stateReader.IsDBNull(3));
            }

            handler.MicrosoftFeed = $"""
                <rss><channel>
                  <item><title>Microsoft Admin Center</title><link>https://status.cloud.microsoft/</link><description>This site is updated when service issues are preventing tenant administrators in us-east-1 from accessing Service health in the Microsoft 365 admin center.</description><pubDate>{DateTimeOffset.UtcNow.ToString("r", CultureInfo.InvariantCulture)}</pubDate><guid>mac-status-1</guid><status>Investigating</status></item>
                </channel></rss>
                """;
            var adminCenterOutage = await client.SyncAsync(CancellationToken.None);
            Assert.Equal(1, adminCenterOutage.AddedCount);
            Assert.Equal(0, adminCenterOutage.ResolvedCount);

            handler.MicrosoftFeed = $"""
                <rss><channel>
                  <item><title>Microsoft Admin Center</title><link>https://status.cloud.microsoft/</link><description>This site is updated when service issues are preventing tenant administrators in us-east-1 from accessing Service health in the Microsoft 365 admin center.</description><pubDate>{DateTimeOffset.UtcNow.AddMinutes(1).ToString("r", CultureInfo.InvariantCulture)}</pubDate><guid>mac-status-1</guid><status>Available</status></item>
                </channel></rss>
                """;
            var adminCenterAvailable = await client.SyncAsync(CancellationToken.None);
            Assert.Equal(0, adminCenterAvailable.AddedCount);
            Assert.Equal(1, adminCenterAvailable.ResolvedCount);
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var incident = connection.CreateCommand();
                incident.CommandText = "SELECT is_resolved, status_code FROM cloud_outages WHERE provider='Microsoft 365' AND external_id='mac-status-1'";
                await using var reader = await incident.ExecuteReaderAsync();
                Assert.True(await reader.ReadAsync());
                Assert.True(reader.GetBoolean(0));
                Assert.Equal("available", reader.GetString(1));
            }

            handler.AwsFeed = """
                <rss><channel>
                  <item><title>Amazon EC2 - Bad timestamp</title><description>Do not treat this as current.</description><pubDate>not-a-date</pubDate><guid>aws-invalid-date</guid></item>
                </channel></rss>
                """;
            var invalidTimestamp = await client.SyncAsync(CancellationToken.None);
            Assert.Contains("AWS", invalidTimestamp.FailedProviders);
            Assert.Equal(0, invalidTimestamp.AddedCount);
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    [Fact]
    public async Task ReconciliationPrunesOutOfScopeRowsAndExactDuplicatesEveryRun()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-cloud-cleanup-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            var now = DateTime.UtcNow;
            static string Format(DateTime value) =>
                value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);

            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = """
                    CREATE TABLE cloud_outages (
                        id INTEGER PRIMARY KEY, provider TEXT, service TEXT, title TEXT, description TEXT,
                        link TEXT, is_resolved INTEGER, updated_at DATETIME, external_id TEXT, status_code TEXT,
                        is_maintenance INTEGER NOT NULL DEFAULT 0, window_start DATETIME, window_end DATETIME
                    );
                    CREATE UNIQUE INDEX uq_cloud_outages_provider_external_id ON cloud_outages(provider, external_id);
                    CREATE TABLE microsoft_365_status_state (
                        id INTEGER PRIMARY KEY, last_attempt_at DATETIME, last_success_at DATETIME,
                        last_duration_ms INTEGER, last_http_status INTEGER, last_error TEXT
                    );
                    """;
                await setup.ExecuteNonQueryAsync();

                async Task SeedAsync(
                    string provider,
                    string service,
                    string title,
                    string description,
                    string link,
                    bool resolved,
                    DateTime updatedAt,
                    string? externalId = null)
                {
                    await using var insert = connection.CreateCommand();
                    insert.CommandText = """
                        INSERT INTO cloud_outages (
                            provider, service, title, description, link, is_resolved, updated_at,
                            external_id, status_code, is_maintenance, window_start, window_end
                        ) VALUES (
                            $provider, $service, $title, $description, $link, $resolved, $updated,
                            $external_id, '', 0, NULL, NULL
                        )
                        """;
                    insert.Parameters.AddWithValue("$provider", provider);
                    insert.Parameters.AddWithValue("$service", service);
                    insert.Parameters.AddWithValue("$title", title);
                    insert.Parameters.AddWithValue("$description", description);
                    insert.Parameters.AddWithValue("$link", link);
                    insert.Parameters.AddWithValue("$resolved", resolved);
                    insert.Parameters.AddWithValue("$updated", Format(updatedAt));
                    insert.Parameters.AddWithValue("$external_id", (object?)externalId ?? DBNull.Value);
                    await insert.ExecuteNonQueryAsync();
                }

                const string awsTitle = "Amazon EC2 API issue";
                const string awsDescription = "Elevated errors in us-east-1";
                const string awsLink = "https://aws.example.test/incident/1";
                await SeedAsync("AWS", "Amazon EC2", awsTitle, awsDescription, awsLink, false, now.AddMinutes(-16));
                await SeedAsync("AWS", "Amazon EC2", awsTitle, awsDescription, awsLink, false, now.AddMinutes(-8));
                await SeedAsync("AWS", "Amazon EC2", awsTitle, awsDescription, awsLink, false, now.AddMinutes(-7), "aws-guid-1");
                await SeedAsync("AWS", "Amazon EC2", awsTitle, awsDescription, awsLink, false, now.AddMinutes(-6), "aws-guid-2");
                await SeedAsync("AWS", "Amazon EC2", awsTitle, "A distinct update in us-east-1", awsLink, false, now.AddMinutes(-5));
                await SeedAsync("AWS", "Amazon EC2", awsTitle, awsDescription, awsLink, true, now.AddMinutes(-4));

                const string azureTitle = "Azure SQL latency";
                const string azureDescription = "Latency in eastus2";
                const string azureLink = "https://azure.example.test/incident/1";
                await SeedAsync("Azure", "Azure SQL", azureTitle, azureDescription, azureLink, false, now.AddMinutes(-10));
                await SeedAsync("Azure", "Azure SQL", azureTitle, azureDescription, azureLink, false, now.AddMinutes(-3));

                await SeedAsync("AWS", "AWS", "Global AWS event", "Global impact", "https://aws.example.test/global", false, now.AddMinutes(-2), "aws-global-1");
                await SeedAsync("Microsoft 365", "Microsoft 365", "Unscoped Microsoft event", "Service issue", "https://m365.example.test/1", false, now.AddMinutes(-2), "m365-global-1");
            }

            var store = new SqliteCloudStatusSyncStore(connections);
            var state = new Microsoft365FeedState(now, null, null, null, null);
            var first = await store.ReconcileAsync([], state, now.AddDays(-3), CancellationToken.None);
            Assert.Equal(2, first.OutOfScopeRowsRemovedCount);
            Assert.Equal(3, first.DuplicatesRemovedCount);

            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var counts = connection.CreateCommand();
                counts.CommandText = """
                    SELECT
                        COUNT(*),
                        SUM(CASE WHEN provider = 'AWS' AND external_id IS NOT NULL THEN 1 ELSE 0 END),
                        SUM(CASE WHEN provider = 'Azure' AND title = $title THEN 1 ELSE 0 END),
                        MAX(CASE WHEN provider = 'Azure' AND title = $title THEN updated_at END)
                    FROM cloud_outages
                    """;
                counts.Parameters.AddWithValue("$title", "Azure SQL latency");
                await using var reader = await counts.ExecuteReaderAsync();
                Assert.True(await reader.ReadAsync());
                Assert.Equal(5, reader.GetInt32(0));
                Assert.Equal(2, reader.GetInt32(1));
                Assert.Equal(1, reader.GetInt32(2));
                Assert.Equal(Format(now.AddMinutes(-3)), reader.GetString(3));
            }

            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var duplicate = connection.CreateCommand();
                duplicate.CommandText = """
                    INSERT INTO cloud_outages (
                        provider, service, title, description, link, is_resolved, updated_at,
                        external_id, status_code, is_maintenance, window_start, window_end
                    ) VALUES (
                        'AWS', 'Amazon EC2', 'Amazon EC2 API issue', 'Elevated errors in us-east-1',
                        'https://aws.example.test/incident/1', 0, $updated, NULL, '', 0, NULL, NULL
                    )
                    """;
                duplicate.Parameters.AddWithValue("$updated", Format(now.AddMinutes(-12)));
                await duplicate.ExecuteNonQueryAsync();
            }

            var second = await store.ReconcileAsync([], state, now.AddDays(-3), CancellationToken.None);
            Assert.Equal(0, second.OutOfScopeRowsRemovedCount);
            Assert.Equal(1, second.DuplicatesRemovedCount);
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var count = connection.CreateCommand();
                count.CommandText = "SELECT COUNT(*) FROM cloud_outages";
                Assert.Equal(5L, (long)(await count.ExecuteScalarAsync())!);
            }
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    private sealed class SapSettings(string sapFeedUrl) : IOperationalIntegrationSettingsStore
    {
        public Task<OperationalIntegrationSettings> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new OperationalIntegrationSettings(
                "", "", "", "", "", "", false, true, "", 15, 500, "", "", sapFeedUrl, new Dictionary<string, string>()));

        public Task<ElasticClientSettings> GetElasticClientSettingsAsync(CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task SaveAsync(OperationalIntegrationSettingsUpdate update, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<GisLinkSettingsStorage> GetGisLinkSettingsAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new GisLinkSettingsStorage(null, false));

        public Task<string?> GetGisCredentialJsonAsync(CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task SaveGisLinkSettingsAsync(string linksJson, string? credentialJson, bool credentialProvided, string updatedBy, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class FeedHandler(
        string awsFeed,
        string microsoftFeed,
        string sapFeed,
        string googleFeed,
        string azureFeed) : HttpMessageHandler
    {
        public string AwsFeed { get; set; } = awsFeed;

        public string MicrosoftFeed { get; set; } = microsoftFeed;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri?.ToString();
            var body = url switch
            {
                AwsUrl => AwsFeed,
                GoogleUrl => googleFeed,
                AzureUrl => azureFeed,
                MicrosoftUrl => MicrosoftFeed,
                SapUrl => sapFeed,
                _ => "<rss><channel /></rss>",
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/rss+xml"),
            });
        }
    }
}
