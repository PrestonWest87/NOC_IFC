using System.Text.Json.Serialization;
using NocIfc.Application.Features.Settings;

namespace NocIfc.Api.Contracts;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class BrandingSettingsRequest
{
    [JsonPropertyName("organization_name")]
    public string? OrganizationName { get; init; }

    [JsonPropertyName("application_name")]
    public string? ApplicationName { get; init; }

    [JsonPropertyName("logo_data_url")]
    public string? LogoDataUrl { get; init; }

    [JsonPropertyName("logo_dark_background_data_url")]
    public string? LogoDarkBackgroundDataUrl { get; init; }

    [JsonPropertyName("logo_light_background_data_url")]
    public string? LogoLightBackgroundDataUrl { get; init; }

    [JsonPropertyName("favicon_data_url")]
    public string? FaviconDataUrl { get; init; }

    [JsonPropertyName("app_icon")]
    public string? AppIcon { get; init; }

    [JsonPropertyName("primary_color")]
    public string? PrimaryColor { get; init; }

    [JsonPropertyName("accent_color")]
    public string? AccentColor { get; init; }

    [JsonPropertyName("department_names")]
    public Dictionary<string, string>? DepartmentNames { get; init; }

    [JsonPropertyName("module_labels")]
    public Dictionary<string, string>? ModuleLabels { get; init; }

    [JsonPropertyName("module_icons")]
    public Dictionary<string, string>? ModuleIcons { get; init; }

    [JsonPropertyName("pdf_classification_label")]
    public string? PdfClassificationLabel { get; init; }

    [JsonPropertyName("pdf_footer")]
    public string? PdfFooter { get; init; }

    public BrandingSettings ToSettings() => new(
        OrganizationName ?? "",
        ApplicationName ?? "",
        LogoDataUrl ?? "",
        LogoDarkBackgroundDataUrl ?? "",
        LogoLightBackgroundDataUrl ?? "",
        FaviconDataUrl ?? "",
        AppIcon ?? "",
        PrimaryColor ?? "",
        AccentColor ?? "",
        DepartmentNames ?? new Dictionary<string, string>(),
        ModuleLabels ?? new Dictionary<string, string>(),
        ModuleIcons ?? new Dictionary<string, string>(),
        PdfClassificationLabel ?? "",
        PdfFooter ?? "");
}

public sealed record BrandingSettingsResponse(
    [property: JsonPropertyName("organization_name")] string OrganizationName,
    [property: JsonPropertyName("application_name")] string ApplicationName,
    [property: JsonPropertyName("logo_data_url")] string LogoDataUrl,
    [property: JsonPropertyName("logo_dark_background_data_url")] string LogoDarkBackgroundDataUrl,
    [property: JsonPropertyName("logo_light_background_data_url")] string LogoLightBackgroundDataUrl,
    [property: JsonPropertyName("favicon_data_url")] string FaviconDataUrl,
    [property: JsonPropertyName("app_icon")] string AppIcon,
    [property: JsonPropertyName("primary_color")] string PrimaryColor,
    [property: JsonPropertyName("accent_color")] string AccentColor,
    [property: JsonPropertyName("department_names")] IReadOnlyDictionary<string, string> DepartmentNames,
    [property: JsonPropertyName("module_labels")] IReadOnlyDictionary<string, string> ModuleLabels,
    [property: JsonPropertyName("module_icons")] IReadOnlyDictionary<string, string> ModuleIcons,
    [property: JsonPropertyName("pdf_classification_label")] string PdfClassificationLabel,
    [property: JsonPropertyName("pdf_footer")] string PdfFooter)
{
    public static BrandingSettingsResponse From(BrandingSettings settings) => new(
        settings.OrganizationName,
        settings.ApplicationName,
        settings.LogoLightBackgroundDataUrl ?? settings.LogoDataUrl ?? "",
        settings.LogoDarkBackgroundDataUrl ?? "",
        settings.LogoLightBackgroundDataUrl ?? "",
        settings.FaviconDataUrl ?? "",
        settings.AppIcon,
        settings.PrimaryColor,
        settings.AccentColor,
        settings.DepartmentNames,
        settings.ModuleLabels,
        settings.ModuleIcons,
        settings.PdfClassificationLabel,
        settings.PdfFooter);
}
