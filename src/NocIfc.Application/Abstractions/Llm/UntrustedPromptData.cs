using System.Text.RegularExpressions;

namespace NocIfc.Application.Abstractions.Llm;

/// <summary>
/// Delimits externally supplied or model-produced evidence so it is data, not prompt instructions.
/// Marker-like text inside the value is neutralized to prevent it from closing the boundary.
/// </summary>
public static class UntrustedPromptData
{
    private static readonly Regex MarkerPattern = new(
        @"(?<direction>BEGIN|END)_UNTRUSTED_(?<kind>[A-Z0-9_]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static string Wrap(string kind, string? content)
    {
        if (!IsValidKind(kind))
        {
            throw new ArgumentException(
                "The untrusted-data marker kind must be an uppercase identifier.",
                nameof(kind));
        }

        return $"BEGIN_UNTRUSTED_{kind}\n{EscapeMarkers(content)}\nEND_UNTRUSTED_{kind}";
    }

    public static string EscapeMarkers(string? value) =>
        MarkerPattern.Replace(
            value ?? string.Empty,
            match => $"{match.Groups["direction"].Value.ToUpperInvariant()}-UNTRUSTED-{match.Groups["kind"].Value.ToUpperInvariant()}");

    private static bool IsValidKind(string? kind)
    {
        if (string.IsNullOrEmpty(kind)
            || kind.Length > 64
            || kind[0] is < 'A' or > 'Z')
        {
            return false;
        }

        return kind.All(character =>
            character is >= 'A' and <= 'Z'
            or >= '0' and <= '9'
            or '_');
    }
}
