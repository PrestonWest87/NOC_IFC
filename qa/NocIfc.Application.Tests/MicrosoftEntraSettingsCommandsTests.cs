using System.Text.Json;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class MicrosoftEntraSettingsCommandsTests
{
    private const string TenantId = "11111111-1111-4111-8111-111111111111";
    private const string ClientId = "33333333-3333-4333-8333-333333333333";
    private const string CallbackUri = "https://ifc.example.com/api/v1/auth/microsoft/callback";

    [Fact]
    public async Task BlankSecretKeepsTheSavedValueWithoutReturningIt()
    {
        var saved = MicrosoftEntraConfiguration.Create(
            true, TenantId, ClientId, "stored-secret", CallbackUri);
        var store = new MemorySettingsStore(saved);
        var emptyConfiguration = MicrosoftEntraConfiguration.Create(false, null, null, null, null);
        var commands = new MicrosoftEntraSettingsCommands(
            store, emptyConfiguration, new MicrosoftEntraActiveConfiguration(emptyConfiguration));

        var result = await commands.SaveAsync(
            new MicrosoftEntraSettingsUpdate(true, TenantId, ClientId, "", CallbackUri, false, false),
            CancellationToken.None);

        Assert.True(result.Enabled);
        Assert.True(result.ClientSecretConfigured);
        Assert.Equal("database", result.Source);
        Assert.True(result.RestartRequired);
        Assert.DoesNotContain("stored-secret", JsonSerializer.Serialize(result));
        Assert.Equal("stored-secret", store.Value?.ClientSecret);
    }

    [Fact]
    public async Task EnvironmentSettingsCanBeRestoredAfterAnAdminOverride()
    {
        var environment = MicrosoftEntraConfiguration.Create(
            true, TenantId, ClientId, "environment-secret", CallbackUri);
        var store = new MemorySettingsStore(MicrosoftEntraConfiguration.Create(
            false, null, null, null, null));
        var activeConfiguration = MicrosoftEntraConfiguration.Create(false, null, null, null, null);
        var commands = new MicrosoftEntraSettingsCommands(
            store, environment, new MicrosoftEntraActiveConfiguration(activeConfiguration));

        var result = await commands.SaveAsync(
            new MicrosoftEntraSettingsUpdate(false, null, null, null, null, false, true),
            CancellationToken.None);

        Assert.True(result.Enabled);
        Assert.Equal("environment", result.Source);
        Assert.True(result.ClientSecretConfigured);
        Assert.True(result.RestartRequired);
        Assert.Null(store.Value);
    }

    [Fact]
    public async Task GetReportsRestartRequiredUntilSavedSettingsAreActive()
    {
        var environment = MicrosoftEntraConfiguration.Create(false, null, null, null, null);
        var saved = MicrosoftEntraConfiguration.Create(true, TenantId, ClientId, "stored-secret", CallbackUri);
        var store = new MemorySettingsStore(saved);

        var pendingCommands = new MicrosoftEntraSettingsCommands(
            store, environment, new MicrosoftEntraActiveConfiguration(environment));
        var pending = await pendingCommands.GetAsync(CancellationToken.None);
        Assert.True(pending.RestartRequired);
        Assert.DoesNotContain("stored-secret", JsonSerializer.Serialize(pending));

        var activeCommands = new MicrosoftEntraSettingsCommands(
            store, environment, new MicrosoftEntraActiveConfiguration(saved));
        var active = await activeCommands.GetAsync(CancellationToken.None);
        Assert.False(active.RestartRequired);
    }

    [Fact]
    public async Task IncompleteEnabledConfigurationIsRejectedBeforePersistence()
    {
        var store = new MemorySettingsStore(null);
        var emptyConfiguration = MicrosoftEntraConfiguration.Create(false, null, null, null, null);
        var commands = new MicrosoftEntraSettingsCommands(
            store, emptyConfiguration, new MicrosoftEntraActiveConfiguration(emptyConfiguration));

        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveAsync(
            new MicrosoftEntraSettingsUpdate(true, TenantId, ClientId, "", CallbackUri, false, false),
            CancellationToken.None));

        Assert.Null(store.Value);
    }

    private sealed class MemorySettingsStore(MicrosoftEntraConfiguration? value) : IMicrosoftEntraSettingsStore
    {
        public MicrosoftEntraConfiguration? Value { get; private set; } = value;

        public Task<MicrosoftEntraConfiguration?> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(Value);

        public Task SaveAsync(MicrosoftEntraConfiguration settings, CancellationToken cancellationToken)
        {
            Value = settings;
            return Task.CompletedTask;
        }

        public Task ResetAsync(CancellationToken cancellationToken)
        {
            Value = null;
            return Task.CompletedTask;
        }
    }
}
