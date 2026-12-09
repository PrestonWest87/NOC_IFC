using System.Text.RegularExpressions;

namespace NocIfc.Infrastructure.Hosting;

/// <summary>
/// Scrubs credentials and personal data from log text: URL credentials, Bearer/Basic values, JWTs, values of
/// secret-named fields (token, password, api_key, ...), email addresses, IPv4/IPv6 addresses, phone numbers, and
/// token-shaped strings. Backup/restore ids (32-character hex GUIDs) and hashes are kept so logs stay traceable.
/// </summary>
public static partial class LogRedactor
{
    public static string Redact(string text)
    {
        if (string.IsNullOrEmpty(text)) return text;
        text = UrlCredentials().Replace(text, "[redacted]@");
        text = AuthorizationScheme().Replace(text, "$1 [redacted]");
        text = Jwt().Replace(text, "[redacted]");
        text = SecretField().Replace(text, "${name}${quote}[redacted]");
        text = Email().Replace(text, "[email]");
        text = IPv4().Replace(text, "[ip]");
        text = IPv6Candidate().Replace(text, match =>
            match.Value.Contains("::", StringComparison.Ordinal) || HexLetter().IsMatch(match.Value) ? "[ip]" : match.Value);
        text = Phone().Replace(text, "[phone]");
        return TokenCandidate().Replace(text, match => LooksRandom(match.Value) ? "[redacted]" : match.Value);
    }

    // Random base64url tokens switch between upper, lower, digit, and separator on about 65% of adjacent characters;
    // migration names and CamelCase identifiers stay under 40% (0.36 for the longest .NET method names seen in stack
    // traces). About 0.1% of bare tokens fall under the line; tokens next to a key name are caught by SecretField.
    // Pure hex (ids, hashes) is never treated as a token.
    private static bool LooksRandom(string value)
    {
        if (!NonHexLetter().IsMatch(value)) return false;
        // Prefixed ids and file names (stage-<hex>, noc-ifc-manual-20261209T170600Z-<hex>) split into plain words, hex,
        // and compact UTC timestamps; random tokens practically never do.
        if (value.Split('-', '_').All(part => part.Length == 0 || IdSegment().IsMatch(part))) return false;
        var switches = 0;
        for (var index = 1; index < value.Length; index++)
        {
            if (Kind(value[index]) != Kind(value[index - 1])) switches++;
        }
        return switches >= 0.40 * (value.Length - 1);
    }

    private static int Kind(char character) =>
        char.IsAsciiDigit(character) ? 0 : char.IsAsciiLetterUpper(character) ? 1 : char.IsAsciiLetterLower(character) ? 2 : 3;

    [GeneratedRegex(@"(?<=://)[^/\s:@]+:[^/\s@]+@")]
    private static partial Regex UrlCredentials();

    [GeneratedRegex(@"\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*", RegexOptions.IgnoreCase)]
    private static partial Regex AuthorizationScheme();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")]
    private static partial Regex Jwt();

    // A secret-named key followed by = or : (query strings, headers, JSON, key=value logs); the name is kept.
    [GeneratedRegex(@"(?<name>""?\b(?:access_token|refresh_token|id_token|token|api[_-]?key|apikey|password|passwd|pwd|secret|client_secret|authorization|cookie|set-cookie|session(?:_id)?)""?\s*[=:]\s*)(?<quote>""?)[^\s""&,;}]+", RegexOptions.IgnoreCase)]
    private static partial Regex SecretField();

    [GeneratedRegex(@"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")]
    private static partial Regex Email();

    // Not preceded by '=' so assembly versions such as Version=10.0.0.0 in stack traces stay readable.
    [GeneratedRegex(@"(?<![\w.=])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")]
    private static partial Regex IPv4();

    // Colon-separated hex groups; only redacted when they look like an address (contain "::" or a hex letter),
    // so clock times such as 16:43:08 are kept.
    [GeneratedRegex(@"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")]
    private static partial Regex IPv6Candidate();

    [GeneratedRegex("[A-Fa-f]")]
    private static partial Regex HexLetter();

    [GeneratedRegex(@"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)")]
    private static partial Regex Phone();

    // 32+ URL-safe characters; redacted only when they look random (see LooksRandom).
    [GeneratedRegex(@"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{32,}(?![A-Za-z0-9_\-])")]
    private static partial Regex TokenCandidate();

    [GeneratedRegex("[G-Zg-z]")]
    private static partial Regex NonHexLetter();

    [GeneratedRegex(@"^(?:[0-9A-Fa-f]+|[a-z]+|[A-Z]+|[A-Z][a-z]+|\d{8}T\d{6}Z)$")]
    private static partial Regex IdSegment();
}
