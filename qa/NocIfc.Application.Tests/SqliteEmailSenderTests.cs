using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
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

    [Fact]
    public async Task RelayWithoutStartTlsReturnsTheReasonInsteadOfAGenericFailure()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var relay = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            var stream = client.GetStream();
            var reader = new StreamReader(stream, Encoding.ASCII);
            async Task Reply(string line) => await stream.WriteAsync(Encoding.ASCII.GetBytes(line + "\r\n"));
            await Reply("220 relay.test ESMTP");
            await reader.ReadLineAsync(); // EHLO
            await Reply("250-relay.test");
            await Reply("250 SIZE 1000000"); // No STARTTLS capability.
            await reader.ReadLineAsync();
        });

        var result = await SendWith(port, SmtpTlsValidation.Strict);
        await relay.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.False(result.Success);
        Assert.Equal("The SMTP server does not offer STARTTLS on this port.", result.Message);
    }

    [Fact]
    public async Task UnreachableRelayReturnsTheConnectionError()
    {
        int port;
        using (var reserved = new TcpListener(IPAddress.Loopback, 0))
        {
            reserved.Start();
            port = ((IPEndPoint)reserved.LocalEndpoint).Port;
        }

        var result = await SendWith(port, SmtpTlsValidation.NoRevocation);

        Assert.False(result.Success);
        Assert.StartsWith("Could not connect to the SMTP server:", result.Message);
    }

    [Fact]
    public async Task SelfSignedRelayCertificateIsRejectedWhenStrictAndAcceptedWhenValidationIsNone()
    {
        using var certificate = SelfSignedCertificate();

        var strict = await SendThroughStartTlsRelay(certificate, SmtpTlsValidation.Strict);
        var none = await SendThroughStartTlsRelay(certificate, SmtpTlsValidation.None);

        Assert.False(strict.Success);
        Assert.StartsWith("SMTP TLS handshake failed:", strict.Message);
        Assert.Contains("CN=relay.test", strict.Message); // The failed checks and certificate are named.
        Assert.Contains("SMTP_TLS_VALIDATION=none", strict.Message);
        Assert.DoesNotContain("RemoteCertificateValidationCallback", strict.Message);
        Assert.True(none.Success, none.Message);
    }

    private static async Task<EmailSendResult> SendThroughStartTlsRelay(X509Certificate2 certificate, SmtpTlsValidation validation)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var relay = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            Stream stream = client.GetStream();
            var reader = new StreamReader(stream, Encoding.ASCII);
            async Task Reply(string line)
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes(line + "\r\n"));
                await stream.FlushAsync();
            }
            await Reply("220 relay.test ESMTP");
            await reader.ReadLineAsync();
            await Reply("250-relay.test");
            await Reply("250 STARTTLS");
            await reader.ReadLineAsync();
            await Reply("220 Ready to start TLS");
            var tls = new SslStream(stream);
            try
            {
                await tls.AuthenticateAsServerAsync(certificate);
            }
            catch (Exception)
            {
                return; // The client refused the certificate.
            }
            stream = tls;
            reader = new StreamReader(stream, Encoding.ASCII);
            while (await reader.ReadLineAsync() is { } line)
            {
                if (line.StartsWith("EHLO", StringComparison.OrdinalIgnoreCase)) { await Reply("250-relay.test"); await Reply("250 SIZE 1000000"); }
                else if (line.StartsWith("DATA", StringComparison.OrdinalIgnoreCase))
                {
                    await Reply("354 Go ahead");
                    while (await reader.ReadLineAsync() is { } data && data != ".") { }
                    await Reply("250 Queued");
                }
                else if (line.StartsWith("QUIT", StringComparison.OrdinalIgnoreCase)) { await Reply("221 Bye"); return; }
                else await Reply("250 OK");
            }
        });
        var result = await SendWith(((IPEndPoint)listener.LocalEndpoint).Port, validation);
        await relay.WaitAsync(TimeSpan.FromSeconds(10));
        return result;
    }

    private static X509Certificate2 SelfSignedCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=relay.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
    }

    [Theory]
    [InlineData(null, SmtpTlsValidation.Strict)]
    [InlineData("strict", SmtpTlsValidation.Strict)]
    [InlineData(" No-Revocation ", SmtpTlsValidation.NoRevocation)]
    [InlineData("none", SmtpTlsValidation.None)]
    public void TlsValidationSettingIsParsedStrictlyByDefault(string? value, SmtpTlsValidation expected)
    {
        Assert.Equal(expected, SmtpTlsOptions.Parse(value).Validation);
        Assert.Throws<InvalidOperationException>(() => SmtpTlsOptions.Parse("off"));
    }

    private static async Task<EmailSendResult> SendWith(int port, SmtpTlsValidation validation)
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-email-relay-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = $"""
                    CREATE TABLE system_config (
                        id INTEGER PRIMARY KEY, smtp_server TEXT, smtp_port INTEGER,
                        smtp_username TEXT, smtp_password TEXT, smtp_sender TEXT, smtp_recipient TEXT,
                        smtp_enabled INTEGER
                    );
                    INSERT INTO system_config VALUES (1, '127.0.0.1', {port}, '', '', 'noc@example.com', '', 1);
                    """;
                await setup.ExecuteNonQueryAsync();
            }
            return await new SqliteEmailSender(connections, new SmtpTlsOptions(validation))
                .SendPlainTextAsync("ops@example.com", "Relay test", "body", CancellationToken.None);
        }
        finally
        {
            File.Delete(databasePath);
        }
    }
}
