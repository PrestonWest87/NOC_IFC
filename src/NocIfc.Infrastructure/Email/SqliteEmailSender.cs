using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using MimeKit;
using NocIfc.Application.Abstractions.Email;
using NocIfc.Infrastructure.Persistence.Sqlite;

namespace NocIfc.Infrastructure.Email;

// How the relay's TLS certificate is checked (SMTP_TLS_VALIDATION). Strict is the default.
public enum SmtpTlsValidation
{
    Strict,        // Trusted chain, matching host name, and online revocation check.
    NoRevocation,  // Trusted chain and host name; skips revocation checks the server cannot reach.
    None,          // Accepts any certificate, matching the retired Python mailer. Opt-in only.
}

public sealed record SmtpTlsOptions(SmtpTlsValidation Validation)
{
    public static SmtpTlsOptions Parse(string? value) => new((value ?? "").Trim().ToLowerInvariant() switch
    {
        "" or "strict" => SmtpTlsValidation.Strict,
        "no-revocation" => SmtpTlsValidation.NoRevocation,
        "none" => SmtpTlsValidation.None,
        _ => throw new InvalidOperationException("SMTP_TLS_VALIDATION must be strict, no-revocation, or none."),
    });
}

public sealed class SqliteEmailSender(
    SqliteConnectionFactory connections,
    SmtpTlsOptions? tlsOptions = null,
    ILogger<SqliteEmailSender>? logger = null) : IEmailSender, IOperationalEmailSender
{
    private readonly SmtpTlsValidation tlsValidation = tlsOptions?.Validation ?? SmtpTlsValidation.Strict;
    private readonly ILogger log = logger ?? NullLogger<SqliteEmailSender>.Instance;

    public Task<EmailSendResult> SendPlainTextAsync(
        string recipientOverride,
        string subject,
        string body,
        CancellationToken cancellationToken) =>
        SendAsync(recipientOverride, subject, body, false, [], cancellationToken);

    public Task<EmailSendResult> SendHtmlAsync(
        string recipientOverride,
        string subject,
        string body,
        CancellationToken cancellationToken) =>
        SendAsync(recipientOverride, subject, body, true, [], cancellationToken);

    public Task<EmailSendResult> SendHtmlWithAttachmentsAsync(
        string recipientOverride,
        string subject,
        string body,
        IReadOnlyList<EmailAttachment> attachments,
        CancellationToken cancellationToken) =>
        SendAsync(recipientOverride, subject, body, true, attachments, cancellationToken);

    public Task<EmailSendResult> SendOperationalEmailAsync(
        OperationalEmailEnvelope envelope,
        CancellationToken cancellationToken)
    {
        if (envelope.ToRecipients.Count == 0)
        {
            return Task.FromResult(new EmailSendResult(false, "At least one To recipient is required."));
        }
        return SendAsync(
            string.Join(", ", envelope.ToRecipients),
            envelope.Subject,
            envelope.TextBody,
            false,
            envelope.Attachments,
            cancellationToken,
            envelope.CcRecipients,
            envelope.BccRecipients,
            envelope.HtmlBody,
            "");
    }

    private async Task<EmailSendResult> SendAsync(
        string recipientOverride,
        string subject,
        string body,
        bool isHtml,
        IReadOnlyList<EmailAttachment> attachments,
        CancellationToken cancellationToken,
        IReadOnlyList<string>? ccRecipients = null,
        IReadOnlyList<string>? bccRecipients = null,
        string? htmlAlternative = null,
        string subjectPrefix = "[NOC FUSION]")
    {
        var profile = await ReadProfileAsync(cancellationToken);
        var recipient = string.IsNullOrWhiteSpace(recipientOverride) ? profile.Recipient : recipientOverride;
        if (!profile.Enabled)
        {
            return Failure(null, profile, "SMTP is disabled in Settings.");
        }
        if (string.IsNullOrWhiteSpace(profile.Server)
            || string.IsNullOrWhiteSpace(profile.Sender)
            || string.IsNullOrWhiteSpace(recipient))
        {
            return Failure(null, profile, "SMTP configuration is incomplete.");
        }

        string? certificateProblem = null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            var message = new MimeMessage();
            message.From.AddRange(InternetAddressList.Parse(profile.Sender));
            message.To.AddRange(InternetAddressList.Parse(recipient));
            if (ccRecipients is { Count: > 0 })
            {
                message.Cc.AddRange(InternetAddressList.Parse(string.Join(", ", ccRecipients)));
            }
            message.Subject = string.IsNullOrEmpty(subjectPrefix) ? subject : $"{subjectPrefix} {subject}";
            if (attachments.Count == 0 && htmlAlternative is null)
            {
                message.Body = new TextPart(isHtml ? "html" : "plain") { Text = body };
            }
            else
            {
                var builder = new BodyBuilder();
                if (htmlAlternative is not null)
                {
                    builder.TextBody = body;
                    builder.HtmlBody = htmlAlternative;
                }
                else if (isHtml)
                {
                    builder.HtmlBody = body;
                }
                else
                {
                    builder.TextBody = body;
                }
                foreach (var attachment in attachments)
                {
                    builder.Attachments.Add(
                        attachment.FileName,
                        attachment.Content,
                        ContentType.Parse(attachment.ContentType));
                }
                message.Body = builder.ToMessageBody();
            }

            using var client = new SmtpClient { Timeout = 10_000 };
            client.CheckCertificateRevocation = tlsValidation == SmtpTlsValidation.Strict;
            // Our own callback records why a certificate fails; MailKit's default reports only "rejected".
            client.ServerCertificateValidationCallback = (_, certificate, chain, errors) =>
            {
                if (tlsValidation == SmtpTlsValidation.None || errors == SslPolicyErrors.None) return true;
                certificateProblem = DescribeCertificateProblem(certificate, chain, errors);
                return false;
            };
            // Port 465 is implicit TLS; other ports must offer STARTTLS, as the Python mailer required.
            var socketOptions = profile.Port == 465 ? SecureSocketOptions.SslOnConnect : SecureSocketOptions.StartTls;
            await client.ConnectAsync(profile.Server, profile.Port, socketOptions, timeout.Token);
            if (!string.IsNullOrEmpty(profile.Username) && !string.IsNullOrEmpty(profile.Password))
            {
                await client.AuthenticateAsync(profile.Username, profile.Password, timeout.Token);
            }

            if (bccRecipients is { Count: > 0 })
            {
                var envelopeRecipients = message.To.Mailboxes
                    .Concat(message.Cc.Mailboxes)
                    .Concat(InternetAddressList.Parse(string.Join(", ", bccRecipients)).Mailboxes)
                    .ToArray();
                var sender = message.From.Mailboxes.FirstOrDefault();
                if (sender is null || envelopeRecipients.Length == 0)
                {
                    return new EmailSendResult(false, "Email recipients are invalid or empty.");
                }
                await client.SendAsync(message, sender, envelopeRecipients, timeout.Token);
            }
            else
            {
                await client.SendAsync(message, timeout.Token);
            }
            await client.DisconnectAsync(true, timeout.Token);
            return new EmailSendResult(true, "Email sent successfully.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Failure(null, profile, "SMTP request timed out after 10 seconds.");
        }
        catch (SslHandshakeException exception)
        {
            return Failure(exception, profile, certificateProblem is null
                ? $"SMTP TLS handshake failed: {exception.InnerException?.Message ?? exception.Message}"
                : $"SMTP TLS handshake failed: {certificateProblem}");
        }
        catch (NotSupportedException exception) when (exception.Message.Contains("STARTTLS", StringComparison.OrdinalIgnoreCase))
        {
            return Failure(exception, profile, "The SMTP server does not offer STARTTLS on this port.");
        }
        catch (MailKit.Security.AuthenticationException exception)
        {
            return Failure(exception, profile, "SMTP authentication failed. Check the username and password.");
        }
        catch (SocketException exception)
        {
            return Failure(exception, profile, $"Could not connect to the SMTP server: {exception.Message}");
        }
        catch (SmtpCommandException exception)
        {
            return Failure(exception, profile, $"The SMTP server rejected the message ({(int)exception.StatusCode}): {exception.Message}");
        }
        catch (Exception exception)
        {
            return Failure(exception, profile, $"SMTP delivery failed: {exception.Message}");
        }
    }

    private async Task<EmailProfile> ReadProfileAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT smtp_server, smtp_port, smtp_username, smtp_password,
                   smtp_sender, smtp_recipient, smtp_enabled
            FROM system_config
            ORDER BY id
            LIMIT 1
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return EmailProfile.Disabled;
        }
        return new EmailProfile(
            !reader.IsDBNull(6) && reader.GetBoolean(6),
            ReadString(reader, 0) ?? "",
            reader.IsDBNull(1) || reader.GetInt32(1) == 0 ? 587 : reader.GetInt32(1),
            ReadString(reader, 2) ?? "",
            ReadString(reader, 3) ?? "",
            ReadString(reader, 4) ?? "",
            ReadString(reader, 5) ?? "");
    }

    // Names the failed checks and suggests the matching SMTP_TLS_VALIDATION or certificate fix.
    private static string DescribeCertificateProblem(X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        var statuses = chain?.ChainStatus
            .Where(status => status.Status != X509ChainStatusFlags.NoError)
            .Select(status => status.Status)
            .Distinct()
            .ToArray() ?? [];
        const X509ChainStatusFlags revocationOnly =
            X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation;
        var problems = new List<string>();
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable)) problems.Add("the relay sent no certificate");
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
        {
            problems.Add("the certificate does not match the configured SMTP server name");
        }
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors))
        {
            problems.Add($"certificate chain errors: {(statuses.Length == 0 ? "unknown" : string.Join(", ", statuses))}");
        }
        var nameMismatch = errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch);
        var trustFailure = statuses.Any(status => (status & ~revocationOnly) != 0);
        var fixes = new List<string>();
        if (nameMismatch) fixes.Add("use the host name on the certificate as the SMTP server");
        if (trustFailure) fixes.Add("install the relay's issuing CA in the containers");
        var hint = fixes.Count == 0
            ? "Only the revocation check failed; set SMTP_TLS_VALIDATION=no-revocation if this server cannot reach CRL/OCSP endpoints."
            : $"To fix, {string.Join(" and ", fixes)}, or set SMTP_TLS_VALIDATION=none.";
        var identity = certificate is null ? "" : $" Certificate subject: {certificate.Subject}; issuer: {certificate.Issuer}.";
        return $"{string.Join("; ", problems)}.{identity} {hint}";
    }

    // Logs the cause with the relay address only; credentials, recipients, and message content are never logged.
    private EmailSendResult Failure(Exception? exception, EmailProfile profile, string message)
    {
        if (message.Length > 500) message = message[..500];
        log.LogWarning(exception, "SMTP delivery failed server={Server} port={Port} tls_validation={TlsValidation} reason={Reason}",
            profile.Server, profile.Port, tlsValidation, message);
        return new EmailSendResult(false, message);
    }

    private static string? ReadString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private sealed record EmailProfile(
        bool Enabled,
        string Server,
        int Port,
        string Username,
        string Password,
        string Sender,
        string Recipient)
    {
        public static EmailProfile Disabled { get; } = new(false, "", 587, "", "", "", "");
    }
}
