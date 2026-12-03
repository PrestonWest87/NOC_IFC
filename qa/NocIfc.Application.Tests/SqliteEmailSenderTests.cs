using NocIfc.Infrastructure.Email;
using NocIfc.Infrastructure.Persistence.Sqlite;
using NocIfc.Application.Abstractions.Email;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteEmailSenderTests
{
    [Fact]
    public async Task DisabledSelectedProviderReturnsWithoutNetworkAccess()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-email-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = """
                    CREATE TABLE system_config (
                        id INTEGER PRIMARY KEY, smtp_server TEXT, smtp_port INTEGER,
                        smtp_username TEXT, smtp_password TEXT, smtp_sender TEXT, smtp_recipient TEXT,
                        smtp_enabled INTEGER
                    );
                    INSERT INTO system_config VALUES (
                        1, 'smtp.example.com', 587, '', '', 'noc@example.com',
                        'security@example.com', 0
                    );
                    """;
                await setup.ExecuteNonQueryAsync();
            }

            var sender = new SqliteEmailSender(connections);
            var result = await sender.SendPlainTextAsync(
                "security@example.com", "Test alert", "body", CancellationToken.None);
            var htmlResult = await sender.SendHtmlAsync(
                "security@example.com", "Test report", "<p>body</p>", CancellationToken.None);
            var attachmentResult = await sender.SendHtmlWithAttachmentsAsync(
                "security@example.com", "Test report", "<p>body</p>",
                [new NocIfc.Application.Abstractions.Email.EmailAttachment("weather.svg", "image/svg+xml", [1, 2, 3])],
                CancellationToken.None);
            var operationalResult = await sender.SendOperationalEmailAsync(
                new OperationalEmailEnvelope(
                    ["security@example.com"], ["noc@example.com"], ["audit@example.com"],
                    "Operational test", "Plain body", "<pre>Plain body</pre>", []),
                CancellationToken.None);
            var missingToResult = await sender.SendOperationalEmailAsync(
                new OperationalEmailEnvelope([], [], ["audit@example.com"], "No To", "Body", "<pre>Body</pre>", []),
                CancellationToken.None);

            Assert.False(result.Success);
            Assert.Equal("SMTP is disabled in Settings.", result.Message);
            Assert.False(htmlResult.Success);
            Assert.Equal("SMTP is disabled in Settings.", htmlResult.Message);
            Assert.False(attachmentResult.Success);
            Assert.Equal("SMTP is disabled in Settings.", attachmentResult.Message);
            Assert.False(operationalResult.Success);
            Assert.Equal("SMTP is disabled in Settings.", operationalResult.Message);
            Assert.False(missingToResult.Success);
            Assert.Equal("At least one To recipient is required.", missingToResult.Message);
        }
        finally
        {
            File.Delete(databasePath);
        }
    }
}
