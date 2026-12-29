using System.Text.Json;
using NocIfc.Api.Contracts;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class AiSmtpSettingsContractsTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    [Fact]
    public void ConfigPatchTracksExplicitClearAndLeavesOmittedSecretsUntouched()
    {
        var request = JsonSerializer.Deserialize<AiSmtpSettingsUpdateRequest>(
            """{"llm_provider":"ollama_native","smtp_server":"smtp.example","smtp_password":null,"llm_enable_thinking":false,"llm_regional_weather_brief_enable_thinking":true,"llm_global_brief_enable_thinking":null,"llm_unified_brief_enable_thinking":false,"llm_internal_brief_enable_thinking":true,"llm_resource_brief_enable_thinking":null,"llm_infrastructure_stability_brief_enable_thinking":false}""",
            WebJson)!;

        var update = request.ToUpdate();

        Assert.Contains("llm_provider", update.ProvidedFields);
        Assert.Contains("smtp_password", update.ProvidedFields);
        Assert.DoesNotContain("llm_api_key", update.ProvidedFields);
        Assert.Null(update.SmtpPassword);
        Assert.Contains("llm_enable_thinking", update.ProvidedFields);
        Assert.False(update.LlmEnableThinking);
        Assert.True(update.LlmRegionalWeatherBriefEnableThinking);
        Assert.Contains("llm_global_brief_enable_thinking", update.ProvidedFields);
        Assert.Null(update.LlmGlobalBriefEnableThinking);
        Assert.False(update.LlmUnifiedBriefEnableThinking);
        Assert.True(update.LlmInternalBriefEnableThinking);
        Assert.Null(update.LlmResourceBriefEnableThinking);
        Assert.Contains("llm_infrastructure_stability_brief_enable_thinking", update.ProvidedFields);
        Assert.False(update.LlmInfrastructureStabilityBriefEnableThinking);

        var clearThinking = JsonSerializer.Deserialize<AiSmtpSettingsUpdateRequest>(
            """{"llm_enable_thinking":null}""",
            WebJson)!.ToUpdate();
        Assert.Contains("llm_enable_thinking", clearThinking.ProvidedFields);
        Assert.Null(clearThinking.LlmEnableThinking);
    }

    [Fact]
    public void ConfigPatchRejectsUnknownFieldsAndInvalidSettingTypes()
    {
        var unknown = JsonSerializer.Deserialize<AiSmtpSettingsUpdateRequest>(
            """{"smtp_password":"secret","allowed_actions":["Action: Manage Users"]}""",
            WebJson)!;
        Assert.Throws<ArgumentException>(() => unknown.ToUpdate());

        var wrongType = JsonSerializer.Deserialize<AiSmtpSettingsUpdateRequest>(
            """{"smtp_enabled":"yes"}""",
            WebJson)!;
        Assert.Throws<ArgumentException>(() => wrongType.ToUpdate());

        var invalidThinking = JsonSerializer.Deserialize<AiSmtpSettingsUpdateRequest>(
            """{"llm_global_brief_enable_thinking":"yes"}""",
            WebJson)!;
        Assert.Throws<ArgumentException>(() => invalidThinking.ToUpdate());
    }

    [Fact]
    public void LlmConnectionTestCarriesTheOptionalThinkingOverride()
    {
        var request = JsonSerializer.Deserialize<LlmConnectionTestRequest>(
            """{"llm_provider":"vllm","llm_enable_thinking":true}""",
            WebJson)!;

        Assert.True(request.ToInput().EnableThinking);
    }
}
