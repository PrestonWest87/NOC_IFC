using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using NocIfc.Application.Abstractions.Settings;

namespace NocIfc.Application.Features.Settings;

public sealed record BrandingSettings(
    string OrganizationName,
    string ApplicationName,
    string? LogoDataUrl,
    string? LogoDarkBackgroundDataUrl,
    string? LogoLightBackgroundDataUrl,
    string? FaviconDataUrl,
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
    private const int MaxBrandImageBytes = 512 * 1024;
    private const string SvgNamespace = "http://www.w3.org/2000/svg";
    private const string XlinkNamespace = "http://www.w3.org/1999/xlink";
    private const string XmlNamespace = "http://www.w3.org/XML/1998/namespace";
    private static readonly Regex HexColor = new("^#[0-9a-fA-F]{6}$", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex SvgUrlReference = new(@"url\s*\(\s*([^)]*?)\s*\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly HashSet<string> SafeSvgElements = new(StringComparer.Ordinal)
    {
        "svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon",
        "defs", "linearGradient", "radialGradient", "stop", "clipPath", "mask", "use",
        "title", "desc", "symbol", "marker", "pattern", "text", "tspan", "metadata", "style",
        "filter", "feGaussianBlur", "feColorMatrix", "feComponentTransfer", "feFuncR", "feFuncG",
        "feFuncB", "feFuncA", "feComposite", "feBlend", "feFlood", "feOffset", "feMerge", "feMergeNode",
        "feMorphology", "feTurbulence", "feDisplacementMap", "feConvolveMatrix", "feDiffuseLighting",
        "feSpecularLighting", "feDistantLight", "fePointLight", "feSpotLight", "feTile", "feDropShadow",
    };
    private static readonly HashSet<string> SafeSvgAttributes = new(StringComparer.Ordinal)
    {
        "width", "height", "viewBox", "preserveAspectRatio", "version", "id", "class", "style", "href",
        "x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "d", "points", "transform",
        "fill", "fill-rule", "fill-opacity", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin",
        "stroke-miterlimit", "stroke-dasharray", "stroke-dashoffset", "stroke-opacity", "opacity",
        "clip-path", "clip-rule", "mask", "filter", "gradientUnits", "gradientTransform", "offset",
        "stop-color", "stop-opacity", "spreadMethod", "fx", "fy", "fr", "clipPathUnits", "maskUnits",
        "markerWidth", "markerHeight", "refX", "refY", "orient", "text-anchor", "dominant-baseline",
        "font-family", "font-size", "font-weight", "font-style", "letter-spacing", "display", "visibility",
        "shape-rendering", "text-rendering", "paint-order", "vector-effect", "role", "aria-label",
        "aria-labelledby", "in", "in2", "result", "stdDeviation", "type", "values", "operator",
        "k1", "k2", "k3", "k4", "surfaceScale", "diffuseConstant", "specularConstant",
        "specularExponent", "azimuth", "elevation", "limitingConeAngle", "pointsAtX", "pointsAtY",
        "pointsAtZ", "scale", "xChannelSelector", "yChannelSelector", "numOctaves", "seed",
        "baseFrequency", "stitchTiles", "kernelMatrix", "kernelUnitLength", "divisor", "bias",
        "targetX", "targetY", "edgeMode", "lighting-color", "enable-background",
    };
    private static readonly HashSet<string> SafeSvgStyleProperties = new(StringComparer.OrdinalIgnoreCase)
    {
        "fill", "fill-rule", "fill-opacity", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin",
        "stroke-miterlimit", "stroke-dasharray", "stroke-dashoffset", "stroke-opacity", "opacity",
        "clip-path", "clip-rule", "mask", "filter", "color", "stop-color", "stop-opacity", "transform",
        "font-family", "font-size", "font-weight", "font-style", "letter-spacing", "text-anchor",
        "dominant-baseline", "display", "visibility", "shape-rendering", "text-rendering", "paint-order",
        "vector-effect",
    };
    private static readonly string[] IconKeys =
    [
        "book-open", "boxes", "cable", "chart-line", "file-text", "globe", "layout-dashboard",
        "mail", "map", "network", "radio", "server", "settings", "shield-check",
    ];

    public static BrandingSettings Defaults { get; } = new(
        "NOC Intelligence Fusion Center",
        "NOC IFC",
        "",
        "",
        "",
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
        var legacyLogo = NormalizeImage(input.LogoDataUrl, "logo_data_url");
        var darkBackgroundLogo = NormalizeImage(input.LogoDarkBackgroundDataUrl, "logo_dark_background_data_url");
        var lightBackgroundLogo = NormalizeImage(input.LogoLightBackgroundDataUrl, "logo_light_background_data_url");
        var favicon = NormalizeImage(input.FaviconDataUrl, "favicon_data_url");
        if (legacyLogo.Length > 0)
        {
            if (darkBackgroundLogo.Length == 0 && lightBackgroundLogo.Length == 0)
            {
                darkBackgroundLogo = legacyLogo;
                lightBackgroundLogo = legacyLogo;
            }
            else if (lightBackgroundLogo.Length == 0)
            {
                lightBackgroundLogo = legacyLogo;
            }
        }
        var appIcon = NormalizeIcon(input.AppIcon, "app_icon");
        var primaryColor = NormalizeColor(input.PrimaryColor, "primary_color");
        var accentColor = NormalizeColor(input.AccentColor, "accent_color");
        var classification = OptionalText(input.PdfClassificationLabel, "pdf_classification_label", 64);
        var footer = OptionalText(input.PdfFooter, "pdf_footer", 500);

        return new BrandingSettings(
            organizationName,
            applicationName,
            // Keep the legacy field empty in storage; the API exposes it as an alias of the light-background logo.
            "",
            darkBackgroundLogo,
            lightBackgroundLogo,
            favicon,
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
        var legacyLogo = TryNormalizeStoredImage(stored.LogoDataUrl, "logo_data_url");
        var darkBackgroundLogo = TryNormalizeStoredImage(stored.LogoDarkBackgroundDataUrl, "logo_dark_background_data_url");
        var lightBackgroundLogo = TryNormalizeStoredImage(stored.LogoLightBackgroundDataUrl, "logo_light_background_data_url");
        if (darkBackgroundLogo.Length == 0) darkBackgroundLogo = legacyLogo;
        if (lightBackgroundLogo.Length == 0) lightBackgroundLogo = legacyLogo;

        return new BrandingSettings(
            SafeStoredText(stored.OrganizationName, Defaults.OrganizationName, 120),
            SafeStoredText(stored.ApplicationName, Defaults.ApplicationName, 60),
            legacyLogo,
            darkBackgroundLogo,
            lightBackgroundLogo,
            TryNormalizeStoredImage(stored.FaviconDataUrl, "favicon_data_url"),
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

    private static string NormalizeImage(string? value, string field)
    {
        var dataUrl = value?.Trim() ?? "";
        if (dataUrl.Length == 0) return "";
        if (dataUrl.Length > 700_000)
        {
            throw new ArgumentException($"{field} exceeds the 512 KiB image limit.");
        }

        var comma = dataUrl.IndexOf(',');
        if (comma < 0)
        {
            throw new ArgumentException($"{field} must be a PNG, JPEG, WebP, or SVG data URL.");
        }
        var declaredMime = dataUrl[..comma];
        if (!declaredMime.Equals("data:image/png;base64", StringComparison.OrdinalIgnoreCase)
            && !declaredMime.Equals("data:image/jpeg;base64", StringComparison.OrdinalIgnoreCase)
            && !declaredMime.Equals("data:image/webp;base64", StringComparison.OrdinalIgnoreCase)
            && !declaredMime.Equals("data:image/svg+xml;base64", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"{field} must be a PNG, JPEG, WebP, or SVG data URL.");
        }

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(dataUrl[(comma + 1)..]);
        }
        catch (FormatException)
        {
            throw new ArgumentException($"{field} contains invalid base64 data.");
        }

        if (bytes.Length is 0 or > MaxBrandImageBytes)
        {
            throw new ArgumentException($"{field} must be no larger than 512 KiB.");
        }

        var mime = declaredMime.ToLowerInvariant();
        var validSignature = mime switch
        {
            "data:image/png;base64" => bytes.Length >= 8
                && bytes.AsSpan(0, 8).SequenceEqual(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }),
            "data:image/jpeg;base64" => bytes.Length >= 3
                && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF,
            "data:image/webp;base64" => bytes.Length >= 12
                && bytes.AsSpan(0, 4).SequenceEqual("RIFF"u8)
                && bytes.AsSpan(8, 4).SequenceEqual("WEBP"u8),
            "data:image/svg+xml;base64" => IsSafeSvg(bytes),
            _ => false,
        };
        if (!validSignature)
        {
            throw new ArgumentException($"{field} content does not match a supported image format or contains unsafe SVG content.");
        }
        return $"{mime},{Convert.ToBase64String(bytes)}";
    }

    private static string TryNormalizeStoredImage(string? value, string field)
    {
        try
        {
            return NormalizeImage(value, field);
        }
        catch (ArgumentException)
        {
            return "";
        }
    }

    private static bool IsSafeSvg(byte[] bytes)
    {
        try
        {
            using var stream = new MemoryStream(bytes, writable: false);
            using var reader = XmlReader.Create(stream, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaxBrandImageBytes,
                IgnoreComments = true,
            });
            var document = XDocument.Load(reader, LoadOptions.None);
            var root = document.Root;
            if (root?.Name != XName.Get("svg", SvgNamespace)
                || document.DescendantNodes().OfType<XProcessingInstruction>().Any())
            {
                return false;
            }

            var elements = root.DescendantsAndSelf().ToArray();
            if (elements.Any(element =>
                element.Name.LocalName.Equals("script", StringComparison.OrdinalIgnoreCase)
                || element.Name.LocalName.Equals("foreignObject", StringComparison.OrdinalIgnoreCase)
                || element.Name.LocalName.Equals("image", StringComparison.OrdinalIgnoreCase)
                || element.Name.LocalName.Equals("feImage", StringComparison.OrdinalIgnoreCase)
                || element.Name.LocalName.Equals("animate", StringComparison.OrdinalIgnoreCase)
                || element.Name.LocalName.Equals("animateMotion", StringComparison.OrdinalIgnoreCase)
                || element.Name.LocalName.Equals("animateTransform", StringComparison.OrdinalIgnoreCase)
                || element.Name.LocalName.Equals("set", StringComparison.OrdinalIgnoreCase)
                || element.Name.LocalName.Equals("a", StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            foreach (var element in elements)
            {
                var insideMetadata = element.AncestorsAndSelf().Any(ancestor =>
                    ancestor.Name.LocalName.Equals("metadata", StringComparison.OrdinalIgnoreCase));
                var isInkscapeView = element.Name.LocalName.Equals("namedview", StringComparison.OrdinalIgnoreCase);
                if (element.Name.NamespaceName == SvgNamespace)
                {
                    if (!SafeSvgElements.Contains(element.Name.LocalName)) return false;
                }
                else if (!insideMetadata && !isInkscapeView)
                {
                    return false;
                }

                if (element.Name.LocalName.Equals("style", StringComparison.OrdinalIgnoreCase)
                    && !IsSafeSvgStylesheet(element.Value))
                {
                    return false;
                }

                if (element.Attributes().Any(attribute => !IsSafeSvgAttribute(attribute)))
                {
                    return false;
                }
            }

            return true;
        }
        catch (XmlException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static bool IsSafeSvgAttribute(XAttribute attribute)
    {
        if (attribute.IsNamespaceDeclaration) return true;
        var name = attribute.Name.LocalName;
        if (name.StartsWith("on", StringComparison.OrdinalIgnoreCase)) return false;

        if (attribute.Name.NamespaceName == XlinkNamespace)
        {
            return name.Equals("href", StringComparison.Ordinal)
                && IsLocalSvgReference(attribute.Value);
        }
        if (attribute.Name.NamespaceName == XmlNamespace)
        {
            return name.Equals("space", StringComparison.Ordinal)
                && attribute.Value is "default" or "preserve";
        }
        if (attribute.Name.Namespace != XNamespace.None)
        {
            return HasOnlyLocalSvgReferences(attribute.Value);
        }
        if (name.Equals("href", StringComparison.Ordinal))
        {
            return IsLocalSvgReference(attribute.Value);
        }
        if (attribute.Parent?.Name.LocalName.Equals("namedview", StringComparison.OrdinalIgnoreCase) == true)
        {
            return HasOnlyLocalSvgReferences(attribute.Value);
        }
        if (!SafeSvgAttributes.Contains(name)) return false;
        if (name.Equals("style", StringComparison.OrdinalIgnoreCase))
        {
            return IsSafeSvgStyle(attribute.Value);
        }
        return HasOnlyLocalSvgReferences(attribute.Value);
    }

    private static bool IsSafeSvgStyle(string style)
    {
        foreach (var declaration in style.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var separator = declaration.IndexOf(':');
            if (separator <= 0) return false;
            var property = declaration[..separator].Trim();
            var value = declaration[(separator + 1)..].Trim();
            if (!SafeSvgStyleProperties.Contains(property)
                || value.Length == 0
                || value.Any(character => character is '<' or '>' or '{' or '}' or '@')
                || !HasOnlyLocalSvgReferences(value))
            {
                return false;
            }
        }
        return true;
    }

    private static bool IsSafeSvgStylesheet(string stylesheet) =>
        !stylesheet.Contains('@')
        && !stylesheet.Contains("expression(", StringComparison.OrdinalIgnoreCase)
        && !stylesheet.Contains("javascript:", StringComparison.OrdinalIgnoreCase)
        && !stylesheet.Contains("data:", StringComparison.OrdinalIgnoreCase)
        && HasOnlyLocalSvgReferences(stylesheet);

    private static bool HasOnlyLocalSvgReferences(string value)
    {
        if (value.Contains("javascript:", StringComparison.OrdinalIgnoreCase)
            || value.Contains("data:", StringComparison.OrdinalIgnoreCase)
            || value.Contains("http:", StringComparison.OrdinalIgnoreCase)
            || value.Contains("https:", StringComparison.OrdinalIgnoreCase)
            || value.Contains("file:", StringComparison.OrdinalIgnoreCase)
            || value.Contains("expression(", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (Match match in SvgUrlReference.Matches(value))
        {
            var reference = match.Groups[1].Value.Trim().Trim('\'', '"');
            if (!IsLocalSvgReference(reference)) return false;
        }
        var withoutReferences = SvgUrlReference.Replace(value, "");
        return !withoutReferences.Contains("url(", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsLocalSvgReference(string value)
    {
        var reference = value.Trim();
        return reference.Length > 1
            && reference[0] == '#'
            && reference.AsSpan(1).IndexOfAnyExcept("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-") < 0;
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
