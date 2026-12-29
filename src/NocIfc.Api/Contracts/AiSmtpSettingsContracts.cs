using System.Text.Json;
using System.Text.Json.Serialization;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Api.Contracts;

public sealed class AiSmtpSettingsUpdateRequest
{
    [JsonExtensionData]
    public Dictionary<string, JsonElement> Values { get; init; } = new(StringComparer.Ordinal);

    public AiSmtpSettingsUpdate ToUpdate()
    {
        var allowed = new HashSet<string>(
            [
                "llm_endpoint", "llm_api_key", "llm_model_name", "llm_provider", "is_active",
                "llm_context_window", "llm_enable_thinking", "smtp_enabled", "smtp_server",
                "smtp_port", "smtp_username", "smtp_password", "smtp_sender", "smtp_recipient",
                "llm_regional_weather_brief_enable_thinking", "llm_global_brief_enable_thinking",
                "llm_unified_brief_enable_thinking", "llm_internal_brief_enable_thinking",
                "llm_resource_brief_enable_thinking",
                "llm_infrastructure_stability_brief_enable_thinking",
            ],
            StringComparer.Ordinal);
        var unknown = Values.Keys.FirstOrDefault(field => !allowed.Contains(field));
        if (unknown is not null)
        {
            throw new ArgumentException($"Unsupported configuration field: {unknown}.");
        }

        return new AiSmtpSettingsUpdate(
            ReadString("llm_endpoint"),
            ReadString("llm_api_key"),
            ReadString("llm_model_name"),
            ReadString("llm_provider"),
            ReadBoolean("is_active"),
            ReadInteger("llm_context_window"),
            ReadBoolean("smtp_enabled"),
            ReadString("smtp_server"),
            ReadInteger("smtp_port"),
            ReadString("smtp_username"),
            ReadString("smtp_password"),
            ReadString("smtp_sender"),
            ReadString("smtp_recipient"),
            Values.Keys.ToHashSet(StringComparer.Ordinal),
            ReadBoolean("llm_enable_thinking"),
            ReadBoolean("llm_regional_weather_brief_enable_thinking"),
            ReadBoolean("llm_global_brief_enable_thinking"),
            ReadBoolean("llm_unified_brief_enable_thinking"),
            ReadBoolean("llm_internal_brief_enable_thinking"),
            ReadBoolean("llm_resource_brief_enable_thinking"),
            ReadBoolean("llm_infrastructure_stability_brief_enable_thinking"));
    }

    private string? ReadString(string field)
    {
        if (!Values.TryGetValue(field, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (value.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"{field} must be text or null.");
        }
        return value.GetString();
    }

    private bool? ReadBoolean(string field)
    {
        if (!Values.TryGetValue(field, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new ArgumentException($"{field} must be a boolean.");
        }
        return value.GetBoolean();
    }

    private int? ReadInteger(string field)
    {
        if (!Values.TryGetValue(field, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var number))
        {
            throw new ArgumentException($"{field} must be an integer.");
        }
        return number;
    }
}

public sealed record AiSmtpSettingsResponse(
    [property: JsonPropertyName("llm_endpoint")] string? LlmEndpoint,
    [property: JsonPropertyName("llm_provider")] string LlmProvider,
    [property: JsonPropertyName("llm_api_key_configured")] bool LlmApiKeyConfigured,
    [property: JsonPropertyName("llm_model_name")] string? LlmModelName,
    [property: JsonPropertyName("is_active")] bool? IsActive,
    [property: JsonPropertyName("llm_context_window")] int? LlmContextWindow,
    [property: JsonPropertyName("llm_enable_thinking")] bool? LlmEnableThinking,
    [property: JsonPropertyName("smtp_enabled")] bool? SmtpEnabled,
    [property: JsonPropertyName("smtp_server")] string? SmtpServer,
    [property: JsonPropertyName("smtp_port")] int? SmtpPort,
    [property: JsonPropertyName("smtp_username")] string? SmtpUsername,
    [property: JsonPropertyName("smtp_sender")] string? SmtpSender,
    [property: JsonPropertyName("smtp_recipient")] string? SmtpRecipient,
    [property: JsonPropertyName("smtp_password_configured")] bool SmtpPasswordConfigured,
    [property: JsonPropertyName("llm_regional_weather_brief_enable_thinking")] bool? LlmRegionalWeatherBriefEnableThinking = null,
    [property: JsonPropertyName("llm_global_brief_enable_thinking")] bool? LlmGlobalBriefEnableThinking = null,
    [property: JsonPropertyName("llm_unified_brief_enable_thinking")] bool? LlmUnifiedBriefEnableThinking = null,
    [property: JsonPropertyName("llm_internal_brief_enable_thinking")] bool? LlmInternalBriefEnableThinking = null,
    [property: JsonPropertyName("llm_resource_brief_enable_thinking")] bool? LlmResourceBriefEnableThinking = null,
    [property: JsonPropertyName("llm_infrastructure_stability_brief_enable_thinking")] bool? LlmInfrastructureStabilityBriefEnableThinking = null)
{
    public static AiSmtpSettingsResponse From(AiSmtpSettings settings) => new(
        settings.LlmEndpoint,
        settings.LlmProvider,
        settings.LlmApiKeyConfigured,
        settings.LlmModelName,
        settings.IsActive,
        settings.LlmContextWindow,
        settings.LlmEnableThinking,
        settings.SmtpEnabled,
        settings.SmtpServer,
        settings.SmtpPort,
        settings.SmtpUsername,
        settings.SmtpSender,
        settings.SmtpRecipient,
        settings.SmtpPasswordConfigured,
        settings.LlmRegionalWeatherBriefEnableThinking,
        settings.LlmGlobalBriefEnableThinking,
        settings.LlmUnifiedBriefEnableThinking,
        settings.LlmInternalBriefEnableThinking,
        settings.LlmResourceBriefEnableThinking,
        settings.LlmInfrastructureStabilityBriefEnableThinking);
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class TestEmailRequest
{
    [JsonPropertyName("recipient")]
    public string? Recipient { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class LlmConnectionTestRequest
{
    [JsonPropertyName("llm_provider")]
    public string? Provider { get; init; } = "openai_compatible";

    [JsonPropertyName("llm_endpoint")]
    public string? Endpoint { get; init; } = "";

    [JsonPropertyName("llm_api_key")]
    public string? ApiKey { get; init; } = "";

    [JsonPropertyName("llm_model_name")]
    public string? ModelName { get; init; } = "gpt-4o-mini";

    [JsonPropertyName("llm_enable_thinking")]
    public bool? EnableThinking { get; init; }

    public LlmConnectionTestInput ToInput() =>
        new(Provider, Endpoint, ApiKey, ModelName, EnableThinking);
}
