using NocIfc.Application.Abstractions.Identity;

namespace NocIfc.Application.Features.Identity;

public sealed record MicrosoftEntraAdminSettings(
    bool Enabled,
    string TenantId,
    string ClientId,
    string CallbackUri,
    bool ClientSecretConfigured,
    string Source,
    bool RestartRequired);

public sealed record MicrosoftEntraSettingsUpdate(
    bool Enabled,
    string? TenantId,
    string? ClientId,
    string? ClientSecret,
    string? CallbackUri,
    bool ClearClientSecret,
    bool UseEnvironmentSettings);

public sealed class MicrosoftEntraSettingsCommands(
    IMicrosoftEntraSettingsStore settingsStore,
    MicrosoftEntraConfiguration environmentSettings,
    MicrosoftEntraActiveConfiguration activeSettings)
{
    public async Task<MicrosoftEntraAdminSettings> GetAsync(CancellationToken cancellationToken)
    {
        var saved = await settingsStore.GetAsync(cancellationToken);
        var effectiveSettings = saved ?? environmentSettings;
        return ToAdminSettings(
            effectiveSettings,
            saved is null ? "environment" : "database",
            restartRequired: effectiveSettings != activeSettings.Settings);
    }

    public async Task<MicrosoftEntraAdminSettings> SaveAsync(
        MicrosoftEntraSettingsUpdate update,
        CancellationToken cancellationToken)
    {
        if (update.UseEnvironmentSettings)
        {
            await settingsStore.ResetAsync(cancellationToken);
            return ToAdminSettings(
                environmentSettings,
                "environment",
                restartRequired: environmentSettings != activeSettings.Settings);
        }

        CheckLength(update.TenantId, "tenant ID", 64);
        CheckLength(update.ClientId, "client ID", 64);
        CheckLength(update.ClientSecret, "client secret", 4096);
        CheckLength(update.CallbackUri, "callback URI", 2048);
        if (update.ClearClientSecret && !string.IsNullOrWhiteSpace(update.ClientSecret))
        {
            throw new ArgumentException("Enter a new client secret or choose to clear the saved secret, not both.");
        }

        var saved = await settingsStore.GetAsync(cancellationToken);
        var clientSecret = update.ClearClientSecret
            ? ""
            : !string.IsNullOrWhiteSpace(update.ClientSecret)
                ? update.ClientSecret.Trim()
                : saved?.ClientSecret ?? environmentSettings.ClientSecret;
        var configuration = MicrosoftEntraConfiguration.Create(
            update.Enabled,
            update.TenantId,
            update.ClientId,
            clientSecret,
            update.CallbackUri);

        await settingsStore.SaveAsync(configuration, cancellationToken);
        return ToAdminSettings(
            configuration,
            "database",
            restartRequired: configuration != activeSettings.Settings);
    }

    private static MicrosoftEntraAdminSettings ToAdminSettings(
        MicrosoftEntraConfiguration settings,
        string source,
        bool restartRequired) =>
        new(
            settings.Enabled,
            settings.TenantId,
            settings.ClientId,
            settings.CallbackUri,
            !string.IsNullOrWhiteSpace(settings.ClientSecret),
            source,
            restartRequired);

    private static void CheckLength(string? value, string label, int maximum)
    {
        if (value is { Length: > 0 } && value.Length > maximum)
        {
            throw new ArgumentException($"Microsoft Entra {label} must not exceed {maximum} characters.");
        }
    }
}
