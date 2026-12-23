using System.Text.RegularExpressions;
using NocIfc.Application.Abstractions.Settings;

namespace NocIfc.Application.Features.Settings;

public sealed record BrandingSettings(
    string OrganizationName,
    string ApplicationName,
    string LogoDataUrl,
    string AppIcon,
    string PrimaryColor,
    string AccentColor,
    IReadOnlyDictionary<string, string> DepartmentNames,
    IReadOnlyDictionary<string, string> ModuleLabels,
    IReadOnlyDictionary<string, string> ModuleIcons,
    string PdfClassificationLabel,
    string PdfFooter);

public sealed class BrandingSettingsCommands(IApplicationBrandingStore store)
{
    private const int MaxLogoBytes = 512 * 1024;
    private static readonly Regex HexColor = new("^#[0-9a-fA-F]{6}$", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly string[] IconKeys =
    [
        "book-open", "boxes", "cable", "chart-line", "file-text", "globe", "layout-dashboard",
        "mail", "map", "network", "radio", "server", "settings", "shield-check",
    ];

    public static BrandingSettings Defaults { get; } = new(
        "NOC Intelligence Fusion Center",
        "NOC IFC",
        "",
        "map",
        "#102A43",
        "#087F8C",
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["situational_awareness"] = "Situational awareness",
            ["operations"] = "Operations",
            ["analysis_administration"] = "Analysis & administration",
        },
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["dashboard"] = "Global Dashboards",
            ["threat_telemetry"] = "Threat Telemetry",
            ["regional_grid"] = "Regional Grid",
            ["resources"] = "Resource Allocation",
            ["threat_hunting"] = "Threat Hunting & IOCs",
            ["aiops_rca"] = "AIOps RCA",
            ["fiber_incidents"] = "Fiber Incident Console",
            ["shift_logbook"] = "Shift Logbook",
            ["reporting"] = "Reporting & Briefings",
            ["operational_email"] = "Operational Email",
            ["keyword_analysis"] = "Keyword Analysis",
            ["administration"] = "Administration",
        },
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["dashboard"] = "layout-dashboard",
            ["threat_telemetry"] = "globe",
            ["regional_grid"] = "map",
            ["resources"] = "boxes",
            ["threat_hunting"] = "shield-check",
            ["aiops_rca"] = "radio",
            ["fiber_incidents"] = "cable",
            ["shift_logbook"] = "book-open",
            ["reporting"] = "file-text",
            ["operational_email"] = "mail",
            ["keyword_analysis"] = "chart-line",
            ["administration"] = "settings",
        },
        "EXECUTIVE REPORT",
        "Prepared by NOC Intelligence Fusion Center.");

    public async Task<BrandingSettings> GetAsync(CancellationToken cancellationToken)
    {
        var stored = await store.GetAsync(cancellationToken);
        return stored is null ? Defaults : MergeDefaults(stored);
    }

    public async Task SaveAsync(BrandingSettings submitted, string updatedBy, CancellationToken cancellationToken)
    {
        var normalized = Normalize(submitted);
        await store.SaveAsync(normalized, updatedBy, cancellationToken);
    }

    private static BrandingSettings Normalize(BrandingSettings input)
    {
        var organizationName = RequiredText(input.OrganizationName, "organization_name", 120);
        var applicationName = RequiredText(input.ApplicationName, "application_name", 60);
        var appIcon = NormalizeIcon(input.AppIcon, "app_icon");
        var primaryColor = NormalizeColor(input.PrimaryColor, "primary_color");
        var accentColor = NormalizeColor(input.AccentColor, "accent_color");
        var logo = NormalizeLogo(input.LogoDataUrl);
        var classification = OptionalText(input.PdfClassificationLabel, "pdf_classification_label", 64);
        var footer = OptionalText(input.PdfFooter, "pdf_footer", 500);

        return new BrandingSettings(
            organizationName,
            applicationName,
            logo,
            appIcon,
            primaryColor,
            accentColor,
            NormalizeMap(input.DepartmentNames, Defaults.DepartmentNames, "department_names", 80),
            NormalizeMap(input.ModuleLabels, Defaults.ModuleLabels, "module_labels", 80),
            NormalizeIconMap(input.ModuleIcons, Defaults.ModuleIcons),
            classification,
            footer);
    }

    private static BrandingSettings MergeDefaults(BrandingSettings stored)
    {
        return new BrandingSettings(
            SafeStoredText(stored.OrganizationName, Defaults.OrganizationName, 120),
            SafeStoredText(stored.ApplicationName, Defaults.ApplicationName, 60),
            TryNormalizeStoredLogo(stored.LogoDataUrl),
            IconKeys.Contains(stored.AppIcon, StringComparer.Ordinal) ? stored.AppIcon : Defaults.AppIcon,
            stored.PrimaryColor is { } primaryColor && HexColor.IsMatch(primaryColor) ? primaryColor : Defaults.PrimaryColor,
            stored.AccentColor is { } accentColor && HexColor.IsMatch(accentColor) ? accentColor : Defaults.AccentColor,
            MergeMap(stored.DepartmentNames, Defaults.DepartmentNames),
            MergeMap(stored.ModuleLabels, Defaults.ModuleLabels),
            MergeIconMap(stored.ModuleIcons, Defaults.ModuleIcons),
            SafeStoredText(stored.PdfClassificationLabel, Defaults.PdfClassificationLabel, 64, allowEmpty: true),
            SafeStoredText(stored.PdfFooter, Defaults.PdfFooter, 500, allowEmpty: true));
    }

    private static IReadOnlyDictionary<string, string> NormalizeMap(
        IReadOnlyDictionary<string, string>? submitted,
        IReadOnlyDictionary<string, string> defaults,
        string field,
        int maximumLength)
    {
        if (submitted is not null && submitted.Keys.Any(key => !defaults.ContainsKey(key)))
        {
            throw new ArgumentException($"{field} contains an unsupported key.");
        }

        return defaults.ToDictionary(
            pair => pair.Key,
            pair => submitted is not null && submitted.TryGetValue(pair.Key, out var value)
                ? RequiredText(value, $"{field}.{pair.Key}", maximumLength)
                : pair.Value,
            StringComparer.Ordinal);
    }

    private static IReadOnlyDictionary<string, string> NormalizeIconMap(
        IReadOnlyDictionary<string, string>? submitted,
        IReadOnlyDictionary<string, string> defaults)
    {
        if (submitted is not null && submitted.Keys.Any(key => !defaults.ContainsKey(key)))
        {
            throw new ArgumentException("module_icons contains an unsupported key.");
        }

        return defaults.ToDictionary(
            pair => pair.Key,
            pair => submitted is not null && submitted.TryGetValue(pair.Key, out var value)
                ? NormalizeIcon(value, $"module_icons.{pair.Key}")
                : pair.Value,
            StringComparer.Ordinal);
    }

    private static IReadOnlyDictionary<string, string> MergeMap(
        IReadOnlyDictionary<string, string>? stored,
        IReadOnlyDictionary<string, string> defaults) =>
        defaults.ToDictionary(
            pair => pair.Key,
            pair => stored is not null
                && stored.TryGetValue(pair.Key, out var value)
                && !string.IsNullOrWhiteSpace(value)
                ? SafeStoredText(value, pair.Value, 80)
                : pair.Value,
            StringComparer.Ordinal);

    private static IReadOnlyDictionary<string, string> MergeIconMap(
        IReadOnlyDictionary<string, string>? stored,
        IReadOnlyDictionary<string, string> defaults) =>
        defaults.ToDictionary(
            pair => pair.Key,
            pair => stored is not null
                && stored.TryGetValue(pair.Key, out var value)
                && IconKeys.Contains(value, StringComparer.Ordinal)
                ? value
                : pair.Value,
            StringComparer.Ordinal);

    private static string NormalizeIcon(string? value, string field)
    {
        var icon = value?.Trim() ?? "";
        if (!IconKeys.Contains(icon, StringComparer.Ordinal))
        {
            throw new ArgumentException($"{field} must be selected from the supported icon list.");
        }
        return icon;
    }

    private static string NormalizeColor(string? value, string field)
    {
        var color = value?.Trim() ?? "";
        if (!HexColor.IsMatch(color))
        {
            throw new ArgumentException($"{field} must be a six-digit hexadecimal color such as #102A43.");
        }
        return color.ToUpperInvariant();
    }

    private static string NormalizeLogo(string? value)
    {
        var dataUrl = value?.Trim() ?? "";
        if (dataUrl.Length == 0) return "";
        if (dataUrl.Length > 700_000)
        {
            throw new ArgumentException("logo_data_url exceeds the 512 KiB image limit.");
        }

        var comma = dataUrl.IndexOf(',');
        if (comma < 0 || !dataUrl[..comma].Equals("data:image/png;base64", StringComparison.OrdinalIgnoreCase)
            && !dataUrl[..comma].Equals("data:image/jpeg;base64", StringComparison.OrdinalIgnoreCase)
            && !dataUrl[..comma].Equals("data:image/webp;base64", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("logo_data_url must be a PNG, JPEG, or WebP data URL.");
        }

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(dataUrl[(comma + 1)..]);
        }
        catch (FormatException)
        {
            throw new ArgumentException("logo_data_url contains invalid base64 data.");
        }

        if (bytes.Length is 0 or > MaxLogoBytes)
        {
            throw new ArgumentException("The branding logo must be no larger than 512 KiB.");
        }

        var mime = dataUrl[..comma].ToLowerInvariant();
        var validSignature = mime switch
        {
            "data:image/png;base64" => bytes.Length >= 8
                && bytes.AsSpan(0, 8).SequenceEqual(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }),
            "data:image/jpeg;base64" => bytes.Length >= 3
                && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF,
            "data:image/webp;base64" => bytes.Length >= 12
                && bytes.AsSpan(0, 4).SequenceEqual("RIFF"u8)
                && bytes.AsSpan(8, 4).SequenceEqual("WEBP"u8),
            _ => false,
        };
        if (!validSignature)
        {
            throw new ArgumentException("logo_data_url content does not match its declared image type.");
        }
        return $"{mime},{Convert.ToBase64String(bytes)}";
    }

    private static string TryNormalizeStoredLogo(string? value)
    {
        try
        {
            return NormalizeLogo(value);
        }
        catch (ArgumentException)
        {
            return "";
        }
    }

    private static string RequiredText(string? value, string field, int maximumLength)
    {
        var normalized = value?.Trim() ?? "";
        if (normalized.Length is 0 || normalized.Length > maximumLength)
        {
            throw new ArgumentException($"{field} must contain 1 to {maximumLength} characters.");
        }
        if (normalized.Any(char.IsControl))
        {
            throw new ArgumentException($"{field} cannot contain control characters.");
        }
        return normalized;
    }

    private static string OptionalText(string? value, string field, int maximumLength)
    {
        var normalized = value?.Trim() ?? "";
        if (normalized.Length > maximumLength || normalized.Any(character => char.IsControl(character) && character is not '\n' and not '\r' and not '\t'))
        {
            throw new ArgumentException($"{field} must contain no more than {maximumLength} characters.");
        }
        return normalized;
    }

    private static string SafeStoredText(string? value, string fallback, int maximumLength, bool allowEmpty = false)
    {
        var normalized = value?.Trim() ?? "";
        if ((!allowEmpty && normalized.Length == 0) || normalized.Length > maximumLength || normalized.Any(char.IsControl))
        {
            return fallback;
        }
        return normalized;
    }
}
