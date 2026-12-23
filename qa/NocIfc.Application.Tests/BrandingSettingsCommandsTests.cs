using System.Text;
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

    [Fact]
    public async Task SaveAcceptsSafeSvgLogoVariantsAndFavicon()
    {
        var store = new MemoryStore();
        var commands = new BrandingSettingsCommands(store);
        var darkLogo = SvgDataUrl("""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path fill="#fff" d="M0 0h16v16H0z"/></svg>""");
        var lightLogo = SvgDataUrl("""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="7"/></svg>""");
        var favicon = SvgDataUrl("""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M1 1h14v14H1z"/></svg>""");
        var submitted = BrandingSettingsCommands.Defaults with
        {
            LogoDarkBackgroundDataUrl = darkLogo,
            LogoLightBackgroundDataUrl = lightLogo,
            FaviconDataUrl = favicon,
        };

        await commands.SaveAsync(submitted, "admin", CancellationToken.None);

        Assert.NotNull(store.Saved);
        Assert.Equal("", store.Saved.LogoDataUrl);
        Assert.Equal(darkLogo, store.Saved.LogoDarkBackgroundDataUrl);
        Assert.Equal(lightLogo, store.Saved.LogoLightBackgroundDataUrl);
        Assert.Equal(favicon, store.Saved.FaviconDataUrl);
    }

    [Fact]
    public async Task SaveKeepsLightLogoOutOfAnEmptyDarkVariant()
    {
        var store = new MemoryStore();
        var commands = new BrandingSettingsCommands(store);
        var lightLogo = SvgDataUrl("""<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>""");
        var submitted = BrandingSettingsCommands.Defaults with
        {
            LogoDataUrl = lightLogo,
            LogoLightBackgroundDataUrl = lightLogo,
        };

        await commands.SaveAsync(submitted, "admin", CancellationToken.None);

        Assert.NotNull(store.Saved);
        Assert.Equal("", store.Saved.LogoDarkBackgroundDataUrl);
        Assert.Equal(lightLogo, store.Saved.LogoLightBackgroundDataUrl);
    }

    [Fact]
    public async Task SaveMapsLegacySingleLogoToBothVariants()
    {
        var store = new MemoryStore();
        var commands = new BrandingSettingsCommands(store);
        var logo = SvgDataUrl("""<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>""");
        var submitted = BrandingSettingsCommands.Defaults with { LogoDataUrl = logo };

        await commands.SaveAsync(submitted, "admin", CancellationToken.None);

        Assert.NotNull(store.Saved);
        Assert.Equal("", store.Saved.LogoDataUrl);
        Assert.Equal(logo, store.Saved.LogoDarkBackgroundDataUrl);
        Assert.Equal(logo, store.Saved.LogoLightBackgroundDataUrl);
    }

    [Theory]
    [InlineData("""<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><path d="M0 0"/></svg>""")]
    [InlineData("""<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>""")]
    [InlineData("""<svg xmlns="http://www.w3.org/2000/svg"><use href="https://example.invalid/logo.svg#shape"/></svg>""")]
    public async Task SaveRejectsUnsafeSvg(string svg)
    {
        var commands = new BrandingSettingsCommands(new MemoryStore());
        var submitted = BrandingSettingsCommands.Defaults with { FaviconDataUrl = SvgDataUrl(svg) };

        await Assert.ThrowsAsync<ArgumentException>(() =>
            commands.SaveAsync(submitted, "admin", CancellationToken.None));
    }

    [Fact]
    public async Task LegacyLogoRemainsAvailableAsBothBackgroundVariants()
    {
        var legacy = SvgDataUrl("""<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>""");
        var commands = new BrandingSettingsCommands(new MemoryStore
        {
            Value = BrandingSettingsCommands.Defaults with { LogoDataUrl = legacy },
        });

        var result = await commands.GetAsync(CancellationToken.None);

        Assert.Equal(legacy, result.LogoDataUrl);
        Assert.Equal(legacy, result.LogoDarkBackgroundDataUrl);
        Assert.Equal(legacy, result.LogoLightBackgroundDataUrl);
    }

    private static string SvgDataUrl(string svg) =>
        $"data:image/svg+xml;base64,{Convert.ToBase64String(Encoding.UTF8.GetBytes(svg))}";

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
