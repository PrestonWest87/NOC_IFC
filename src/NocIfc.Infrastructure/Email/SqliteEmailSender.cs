using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Data.Sqlite;
using MimeKit;
using NocIfc.Application.Abstractions.Email;
using NocIfc.Infrastructure.Persistence.Sqlite;

namespace NocIfc.Infrastructure.Email;

public sealed class SqliteEmailSender(
    SqliteConnectionFactory connections) : IEmailSender, IOperationalEmailSender
{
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
            return new EmailSendResult(false, "SMTP is disabled in Settings.");
        }
        if (string.IsNullOrWhiteSpace(profile.Server)
            || string.IsNullOrWhiteSpace(profile.Sender)
            || string.IsNullOrWhiteSpace(recipient))
        {
            return new EmailSendResult(false, "SMTP configuration is incomplete.");
        }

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
            await client.ConnectAsync(profile.Server, profile.Port, SecureSocketOptions.StartTls, timeout.Token);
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
            return new EmailSendResult(false, "SMTP request timed out.");
        }
        catch (MailKit.Security.AuthenticationException)
        {
            return new EmailSendResult(false, "SMTP authentication failed.");
        }
        catch (Exception)
        {
            return new EmailSendResult(false, "SMTP delivery failed.");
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
