using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using NocIfc.Application.Features.Identity;

namespace NocIfc.Api.Contracts;

public sealed record MicrosoftEntraSettingsUpdateRequest
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; init; }

    [JsonPropertyName("tenant_id")]
    [StringLength(64)]
    public string? TenantId { get; init; }

    [JsonPropertyName("client_id")]
    [StringLength(64)]
    public string? ClientId { get; init; }

    [JsonPropertyName("client_secret")]
    [StringLength(4096)]
    public string? ClientSecret { get; init; }

    [JsonPropertyName("callback_uri")]
    [StringLength(2048)]
    public string? CallbackUri { get; init; }

    [JsonPropertyName("clear_client_secret")]
    public bool ClearClientSecret { get; init; }

    [JsonPropertyName("use_environment_settings")]
    public bool UseEnvironmentSettings { get; init; }

    public MicrosoftEntraSettingsUpdate ToUpdate() =>
        new(Enabled, TenantId, ClientId, ClientSecret, CallbackUri, ClearClientSecret, UseEnvironmentSettings);
}

public sealed record MicrosoftEntraSettingsResponse(
    [property: JsonPropertyName("enabled")] bool Enabled,
    [property: JsonPropertyName("tenant_id")] string TenantId,
    [property: JsonPropertyName("client_id")] string ClientId,
    [property: JsonPropertyName("callback_uri")] string CallbackUri,
    [property: JsonPropertyName("client_secret_configured")] bool ClientSecretConfigured,
    [property: JsonPropertyName("source")] string Source,
    [property: JsonPropertyName("restart_required")] bool RestartRequired)
{
    public static MicrosoftEntraSettingsResponse From(MicrosoftEntraAdminSettings settings) =>
        new(
            settings.Enabled,
            settings.TenantId,
            settings.ClientId,
            settings.CallbackUri,
            settings.ClientSecretConfigured,
            settings.Source,
            settings.RestartRequired);
}
