using NocIfc.Application.Abstractions.Email;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Application.Features.Settings;

public sealed record AiSmtpSettings(
    string? LlmEndpoint,
    string LlmProvider,
    bool LlmApiKeyConfigured,
    string? LlmModelName,
    bool? IsActive,
    int? LlmContextWindow,
    bool? SmtpEnabled,
    string? SmtpServer,
    int? SmtpPort,
    string? SmtpUsername,
    string? SmtpSender,
    string? SmtpRecipient,
    bool SmtpPasswordConfigured,
    bool? LlmEnableThinking = null,
    bool? LlmRegionalWeatherBriefEnableThinking = null,
    bool? LlmGlobalBriefEnableThinking = null,
    bool? LlmUnifiedBriefEnableThinking = null,
    bool? LlmInternalBriefEnableThinking = null,
    bool? LlmResourceBriefEnableThinking = null,
    bool? LlmInfrastructureStabilityBriefEnableThinking = null);

public sealed record AiSmtpSettingsUpdate(
    string? LlmEndpoint,
    string? LlmApiKey,
    string? LlmModelName,
    string? LlmProvider,
    bool? IsActive,
    int? LlmContextWindow,
    bool? SmtpEnabled,
    string? SmtpServer,
    int? SmtpPort,
    string? SmtpUsername,
    string? SmtpPassword,
    string? SmtpSender,
    string? SmtpRecipient,
    IReadOnlySet<string> ProvidedFields,
    bool? LlmEnableThinking = null,
    bool? LlmRegionalWeatherBriefEnableThinking = null,
    bool? LlmGlobalBriefEnableThinking = null,
    bool? LlmUnifiedBriefEnableThinking = null,
    bool? LlmInternalBriefEnableThinking = null,
    bool? LlmResourceBriefEnableThinking = null,
    bool? LlmInfrastructureStabilityBriefEnableThinking = null);

public sealed class AiSmtpSettingsCommands(IAiSmtpSettingsStore settings, IEmailSender emailSender)
{
    private static readonly IReadOnlyDictionary<string, int> TextLimits = new Dictionary<string, int>(StringComparer.Ordinal)
    {
        ["llm_endpoint"] = 2048,
        ["llm_api_key"] = 4096,
        ["llm_model_name"] = 256,
        ["smtp_server"] = 255,
        ["smtp_username"] = 254,
        ["smtp_password"] = 1024,
        ["smtp_sender"] = 254,
        ["smtp_recipient"] = 2000,
    };

    private static readonly HashSet<string> RequiredBooleanFields =
    ["is_active", "smtp_enabled"];

    private static readonly HashSet<string> NullableBooleanFields =
    [
        "llm_enable_thinking",
        "llm_regional_weather_brief_enable_thinking",
        "llm_global_brief_enable_thinking",
        "llm_unified_brief_enable_thinking",
        "llm_internal_brief_enable_thinking",
        "llm_resource_brief_enable_thinking",
        "llm_infrastructure_stability_brief_enable_thinking",
    ];

    public Task<AiSmtpSettings?> GetAsync(CancellationToken cancellationToken) =>
        settings.GetAsync(cancellationToken);

    public async Task SaveAsync(AiSmtpSettingsUpdate update, CancellationToken cancellationToken)
    {
        var allowed = TextLimits.Keys.Concat(RequiredBooleanFields).Concat(NullableBooleanFields)
            .Concat(["llm_context_window", "smtp_port", "llm_provider"])
            .ToHashSet(StringComparer.Ordinal);
        if (update.ProvidedFields.Count == 0)
        {
            throw new ArgumentException("Provide at least one configuration setting.");
        }
        var unknown = update.ProvidedFields.FirstOrDefault(field => !allowed.Contains(field));
        if (unknown is not null)
        {
            throw new ArgumentException($"Unsupported configuration field: {unknown}.");
        }

        CheckLength(update.LlmEndpoint, "llm_endpoint", 2048);
        CheckLength(update.LlmApiKey, "llm_api_key", 4096);
        CheckLength(update.LlmModelName, "llm_model_name", 256);
        CheckLength(update.SmtpServer, "smtp_server", 255);
        CheckLength(update.SmtpUsername, "smtp_username", 254);
        CheckLength(update.SmtpPassword, "smtp_password", 1024);
        CheckLength(update.SmtpSender, "smtp_sender", 254);
        CheckLength(update.SmtpRecipient, "smtp_recipient", 2000);

        var provider = update.LlmProvider;
        if (update.ProvidedFields.Contains("llm_provider"))
        {
            provider = string.IsNullOrWhiteSpace(provider) ? "openai_compatible" : provider.Trim().ToLowerInvariant();
            if (provider is not ("openai_compatible" or "ollama_openai" or "ollama_native" or "vllm"))
            {
                throw new ArgumentException($"Unsupported LLM provider: {provider}.");
            }
        }

        if (update.ProvidedFields.Contains("smtp_port") && update.SmtpPort is not (>= 1 and <= 65535))
        {
            throw new ArgumentException("smtp_port must be an integer between 1 and 65535.");
        }
        if (update.ProvidedFields.Contains("llm_context_window")
            && update.LlmContextWindow is { } contextWindow
            && contextWindow is < 4096 or > 1_000_000)
        {
            throw new ArgumentException("llm_context_window must be between 4096 and 1000000.");
        }
        foreach (var field in RequiredBooleanFields)
        {
            if (update.ProvidedFields.Contains(field) && GetBoolean(update, field) is null)
            {
                throw new ArgumentException($"{field} must be a boolean.");
            }
        }

        await settings.SaveAsync(update with { LlmProvider = provider }, cancellationToken);
    }

    public async Task<EmailSendResult> SendTestEmailAsync(string recipient, CancellationToken cancellationToken)
    {
        var address = (recipient ?? "").Trim();
        if (!EmailAddressRules.IsValid(address))
        {
            throw new ArgumentException("Enter one valid email address.");
        }
        return await emailSender.SendPlainTextAsync(
            address,
            "SMTP configuration test",
            "This message confirms that the NOC IFC SMTP relay can deliver mail.",
            cancellationToken);
    }

    private static bool? GetBoolean(AiSmtpSettingsUpdate update, string field) => field switch
    {
        "is_active" => update.IsActive,
        "smtp_enabled" => update.SmtpEnabled,
        "llm_enable_thinking" => update.LlmEnableThinking,
        "llm_regional_weather_brief_enable_thinking" => update.LlmRegionalWeatherBriefEnableThinking,
        "llm_global_brief_enable_thinking" => update.LlmGlobalBriefEnableThinking,
        "llm_unified_brief_enable_thinking" => update.LlmUnifiedBriefEnableThinking,
        "llm_internal_brief_enable_thinking" => update.LlmInternalBriefEnableThinking,
        "llm_resource_brief_enable_thinking" => update.LlmResourceBriefEnableThinking,
        "llm_infrastructure_stability_brief_enable_thinking" => update.LlmInfrastructureStabilityBriefEnableThinking,
        _ => null,
    };

    private static void CheckLength(string? value, string field, int maximum)
    {
        if (value is not null && value.Length > maximum)
        {
            throw new ArgumentException($"{field} must be text no longer than {maximum} characters.");
        }
    }
}
