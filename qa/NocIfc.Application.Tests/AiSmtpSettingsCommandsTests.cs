using NocIfc.Application.Abstractions.Email;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class AiSmtpSettingsCommandsTests
{
    [Fact]
    public async Task ValidatesProviderAndPersistsOnlyProvidedFields()
    {
        var store = new StubStore();
        var email = new StubEmailSender();
        var commands = new AiSmtpSettingsCommands(store, email);
        var update = EmptyUpdate() with
        {
            LlmProvider = " OLLAMA_NATIVE ",
            SmtpEnabled = true,
            SmtpSender = "noc@example.com",
            LlmEnableThinking = true,
            LlmRegionalWeatherBriefEnableThinking = true,
            LlmGlobalBriefEnableThinking = false,
            LlmInfrastructureStabilityBriefEnableThinking = true,
            ProvidedFields = new HashSet<string>([
                "llm_provider", "smtp_enabled", "smtp_sender", "llm_enable_thinking",
                "llm_regional_weather_brief_enable_thinking", "llm_global_brief_enable_thinking",
                "llm_infrastructure_stability_brief_enable_thinking",
            ], StringComparer.Ordinal),
        };

        await commands.SaveAsync(update, CancellationToken.None);

        Assert.NotNull(store.Saved);
        Assert.Equal("ollama_native", store.Saved.LlmProvider);
        Assert.True(store.Saved.LlmEnableThinking);
        Assert.True(store.Saved.LlmRegionalWeatherBriefEnableThinking);
        Assert.False(store.Saved.LlmGlobalBriefEnableThinking);
        Assert.True(store.Saved.LlmInfrastructureStabilityBriefEnableThinking);
        Assert.Contains("llm_provider", store.Saved.ProvidedFields);
        Assert.DoesNotContain("smtp_server", store.Saved.ProvidedFields);
        await commands.SaveAsync(
            EmptyUpdate() with
            {
                LlmEnableThinking = null,
                ProvidedFields = new HashSet<string>(["llm_enable_thinking"], StringComparer.Ordinal),
            },
            CancellationToken.None);
        Assert.Null(store.Saved?.LlmEnableThinking);
        await commands.SaveAsync(
            EmptyUpdate() with
            {
                LlmRegionalWeatherBriefEnableThinking = null,
                ProvidedFields = new HashSet<string>(["llm_regional_weather_brief_enable_thinking"], StringComparer.Ordinal),
            },
            CancellationToken.None);
        Assert.Null(store.Saved?.LlmRegionalWeatherBriefEnableThinking);
        await commands.SaveAsync(
            EmptyUpdate() with
            {
                LlmInfrastructureStabilityBriefEnableThinking = null,
                ProvidedFields = new HashSet<string>(["llm_infrastructure_stability_brief_enable_thinking"], StringComparer.Ordinal),
            },
            CancellationToken.None);
        Assert.Null(store.Saved?.LlmInfrastructureStabilityBriefEnableThinking);
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            EmptyUpdate() with
            {
                ProvidedFields = new HashSet<string>(["active_smtp_provider"], StringComparer.Ordinal),
            },
            CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            EmptyUpdate() with
            {
                SmtpPort = 70000,
                ProvidedFields = new HashSet<string>(["smtp_port"], StringComparer.Ordinal),
            },
            CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            EmptyUpdate() with
            {
                ProvidedFields = new HashSet<string>(["unknown_setting"], StringComparer.Ordinal),
            },
            CancellationToken.None));
    }

    [Fact]
    public async Task TestEmailValidatesOneRecipientAndUsesTheActiveSender()
    {
        var email = new StubEmailSender();
        var commands = new AiSmtpSettingsCommands(new StubStore(), email);
        var result = await commands.SendTestEmailAsync(" noc@example.com ", CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal("noc@example.com", email.Recipient);
        Assert.Equal("SMTP configuration test", email.Subject);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            commands.SendTestEmailAsync("one@example.com, two@example.com", CancellationToken.None));
    }

    private static AiSmtpSettingsUpdate EmptyUpdate() => new(
        null, null, null, null, null, null,
        null, null, null, null, null, null, null,
        new HashSet<string>(StringComparer.Ordinal));

    private sealed class StubStore : IAiSmtpSettingsStore
    {
        public AiSmtpSettingsUpdate? Saved { get; private set; }
        public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) => Task.FromResult<AiSmtpSettings?>(null);
        public Task<string> GetSavedLlmApiKeyForProviderAsync(string provider, CancellationToken cancellationToken) =>
            Task.FromResult("saved-key");
        public Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken)
        {
            Saved = update;
            return Task.CompletedTask;
        }
    }

    private sealed class StubEmailSender : IEmailSender
    {
        public string? Recipient { get; private set; }
        public string? Subject { get; private set; }

        public Task<EmailSendResult> SendPlainTextAsync(
            string recipientOverride,
            string subject,
            string body,
            CancellationToken cancellationToken)
        {
            Recipient = recipientOverride;
            Subject = subject;
            return Task.FromResult(new EmailSendResult(true, "sent"));
        }

        public Task<EmailSendResult> SendHtmlAsync(
            string recipientOverride,
            string subject,
            string body,
            CancellationToken cancellationToken) =>
            SendPlainTextAsync(recipientOverride, subject, body, cancellationToken);

        public Task<EmailSendResult> SendHtmlWithAttachmentsAsync(
            string recipientOverride,
            string subject,
            string body,
            IReadOnlyList<EmailAttachment> attachments,
            CancellationToken cancellationToken) =>
            SendHtmlAsync(recipientOverride, subject, body, cancellationToken);
    }
}
