using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class BrandingSettingsCommandsTests
{
    [Fact]
    public async Task MissingStoredSettingsReturnDefaults()
    {
        var commands = new BrandingSettingsCommands(new MemoryStore());

        var result = await commands.GetAsync(CancellationToken.None);

        Assert.Equal(BrandingSettingsCommands.Defaults, result);
    }

    [Fact]
    public async Task SaveNormalizesNamesColorsAndOptionalFooter()
    {
        var store = new MemoryStore();
        var commands = new BrandingSettingsCommands(store);
        var submitted = BrandingSettingsCommands.Defaults with
        {
            OrganizationName = "  Example Organization ",
            ApplicationName = " Ops ",
            PrimaryColor = "#aBc123",
            PdfFooter = " Prepared by Ops \nShift desk ",
        };

        await commands.SaveAsync(submitted, "admin", CancellationToken.None);

        Assert.NotNull(store.Saved);
        Assert.Equal("Example Organization", store.Saved.OrganizationName);
        Assert.Equal("Ops", store.Saved.ApplicationName);
        Assert.Equal("#ABC123", store.Saved.PrimaryColor);
        Assert.Equal("Prepared by Ops \nShift desk", store.Saved.PdfFooter);
        Assert.Equal("admin", store.UpdatedBy);
    }

    [Fact]
    public async Task SaveRejectsUnsupportedIconKeysAndOversizedLogos()
    {
        var store = new MemoryStore();
        var commands = new BrandingSettingsCommands(store);
        var unsupportedIcon = BrandingSettingsCommands.Defaults with { AppIcon = "not-in-catalog" };
        await Assert.ThrowsAsync<ArgumentException>(() =>
            commands.SaveAsync(unsupportedIcon, "admin", CancellationToken.None));

        var unsupportedModule = BrandingSettingsCommands.Defaults with
        {
            ModuleIcons = new Dictionary<string, string> { ["unknown"] = "map" },
        };
        await Assert.ThrowsAsync<ArgumentException>(() =>
            commands.SaveAsync(unsupportedModule, "admin", CancellationToken.None));

        var bytes = new byte[512 * 1024 + 1];
        new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }.CopyTo(bytes, 0);
        var oversizedLogo = BrandingSettingsCommands.Defaults with
        {
            LogoDataUrl = $"data:image/png;base64,{Convert.ToBase64String(bytes)}",
        };
        await Assert.ThrowsAsync<ArgumentException>(() =>
            commands.SaveAsync(oversizedLogo, "admin", CancellationToken.None));

        Assert.Null(store.Saved);
    }

    [Fact]
    public async Task GetMergesNewDefaultsAndDropsInvalidStoredLogo()
    {
        var stored = BrandingSettingsCommands.Defaults with
        {
            OrganizationName = "Saved Org",
            LogoDataUrl = "data:image/png;base64,not-valid",
            DepartmentNames = new Dictionary<string, string>(),
        };
        var commands = new BrandingSettingsCommands(new MemoryStore { Value = stored });

        var result = await commands.GetAsync(CancellationToken.None);

        Assert.Equal("Saved Org", result.OrganizationName);
        Assert.Equal("", result.LogoDataUrl);
        Assert.Equal(BrandingSettingsCommands.Defaults.DepartmentNames, result.DepartmentNames);
    }

    private sealed class MemoryStore : IApplicationBrandingStore
    {
        public BrandingSettings? Value { get; init; }
        public BrandingSettings? Saved { get; private set; }
        public string? UpdatedBy { get; private set; }

        public Task<BrandingSettings?> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(Value);

        public Task SaveAsync(BrandingSettings settings, string updatedBy, CancellationToken cancellationToken)
        {
            Saved = settings;
            UpdatedBy = updatedBy;
            return Task.CompletedTask;
        }
    }
}
