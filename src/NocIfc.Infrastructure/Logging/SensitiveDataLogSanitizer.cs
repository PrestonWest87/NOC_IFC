using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace NocIfc.Infrastructure.Logging;

/// <summary>
/// Redacts common credentials and personal or network identifiers from process output.
/// All runtime hosts install this at their console sink so rendered ILogger output and
/// direct Console output receive the same treatment.
/// </summary>
public static class SensitiveDataLogSanitizer
{
    private const string Redacted = "[REDACTED]";
    private const string RedactedIp = "[REDACTED_IP]";
    private const int MaximumMessageCharacters = 1_000_000;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);
    private static readonly string[] SensitiveFieldSuffixes =
    [
        "authorization", "authorizationheader", "proxyauthorizationheader", "token", "password", "passwordhash",
        "passwd", "passphrase", "pwd", "secret", "apikey", "apikeyheader",
        "privatekey", "signingkey", "credential", "connectionstring", "cookie", "sessionid",
        "signature", "oauthcode", "authcode", "email", "phone", "phonenumber", "mobile", "address", "street",
        "location", "singleline", "latitude", "longitude", "coordinates", "recipient", "username",
        "userid", "accountid", "user", "fullname", "firstname", "lastname", "displayname", "ssn",
        "socialsecuritynumber", "dateofbirth", "birthdate", "dob", "postalcode", "zipcode", "creditcard",
        "cardnumber", "accountnumber", "auth", "remoteip", "clientip", "ipaddress", "forwardedfor",
        "macaddress", "stageid", "restoreid", "uploadid"
    ];

    private static readonly Regex CookieHeader = CreateRegex(
        @"(?im)(?<prefix>\b(?:cookie|set-cookie)\s*:\s*)[^\r\n]*");
    private static readonly Regex UrlUserInfo = CreateRegex(
        @"(?i)(?<prefix>\b[a-z][a-z0-9+.-]*://)[^/\s@]*@");
    private static readonly Regex SensitiveTextAssignment = CreateRegex(
        """(?i)(?<prefix>(?<![A-Z0-9])['"]?(?<key>[A-Z][A-Z0-9_.-]*)['"]?\s*[:=]\s*)(?<value>[^,\r\n;&}\]]+)""");
    private static readonly Regex SensitiveAssignment = CreateRegex(
        """(?i)(?<prefix>(?<![A-Z0-9])['"]?(?<key>[A-Z][A-Z0-9_.-]*)['"]?\s*[:=]\s*)(?<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&}\]]+)""");
    private static readonly Regex SensitiveQueryParameter = CreateRegex(
        @"(?i)(?<prefix>[?&](?<key>[A-Z][A-Z0-9_.-]*)=)(?<value>[^&#\s]+)");
    private static readonly Regex SensitiveLabel = CreateRegex(
        @"(?i)(?<prefix>\b(?:authorization|token|password|passwd|passphrase|secret|api[_-]?key|email|phone|address|location|coordinates|recipient|username)\b\s+)(?<value>[^,\r\n;]+)");
    private static readonly Regex AuthorizationScheme = CreateRegex(
        @"(?i)\b(?<scheme>Bearer|Basic)\s+[A-Za-z0-9._~+/-]+=*");
    private static readonly Regex Jwt = CreateRegex(
        @"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?![A-Za-z0-9_-])");
    private static readonly Regex PrefixedSecret = CreateRegex(
        @"(?i)(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|npm_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])");
    private static readonly Regex Ipv6Candidate = CreateRegex(
        @"(?<![A-Fa-f0-9:])[A-Fa-f0-9:]{2,}(?:%[A-Za-z0-9_.-]+)?(?![A-Fa-f0-9:])");
    private static readonly Regex Ipv4Candidate = CreateRegex(
        @"(?<![A-Fa-f0-9:.])(?<address>(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})(?::[0-9]{1,5})?(?![A-Fa-f0-9:.])");
    private static readonly Regex MacAddress = CreateRegex(
        @"(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{2}[:-]){5}[A-Fa-f0-9]{2}(?![A-Fa-f0-9])");
    private static readonly Regex EmailAddress = CreateRegex(
        @"(?i)(?<![A-Z0-9._%+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![A-Z0-9.-])");
    private static readonly Regex PhoneNumber = CreateRegex(
        @"(?<![A-Z0-9])(?:\+?1[\s.-]?)?(?:\([0-9]{3}\)|[0-9]{3})[\s.-]?[0-9]{3}[\s.-]?[0-9]{4}(?![A-Z0-9])");
    private static readonly Regex CoordinatePair = CreateRegex(
        @"(?<![A-Z0-9.])[+-]?[0-9]{1,3}\.[0-9]{3,}\s*,\s*[+-]?[0-9]{1,3}\.[0-9]{3,}(?![A-Z0-9.])");

    private static int _consoleRedirectionInstalled;

    /// <summary>
    /// Redacts sensitive values from a rendered log line or exception text.
    /// </summary>
    public static string Sanitize(string? value)
    {
        if (string.IsNullOrEmpty(value)) return value ?? string.Empty;
        if (value.Length > MaximumMessageCharacters)
        {
            return "[LOG_REDACTED: message exceeded sanitization limit]";
        }

        try
        {
            var sanitized = CookieHeader.Replace(value, match => match.Groups["prefix"].Value + Redacted);
            sanitized = UrlUserInfo.Replace(sanitized, match => match.Groups["prefix"].Value + Redacted + "@");
            sanitized = AuthorizationScheme.Replace(sanitized, match => match.Groups["scheme"].Value + " " + Redacted);
            sanitized = SensitiveQueryParameter.Replace(sanitized, RedactSensitiveAssignment);
            sanitized = SensitiveTextAssignment.Replace(sanitized, RedactSensitiveAssignment);
            sanitized = SensitiveAssignment.Replace(sanitized, RedactSensitiveAssignment);
            sanitized = SensitiveLabel.Replace(sanitized, match => match.Groups["prefix"].Value + Redacted);
            sanitized = Jwt.Replace(sanitized, Redacted);
            sanitized = PrefixedSecret.Replace(sanitized, Redacted);
            sanitized = Ipv6Candidate.Replace(sanitized, RedactIpv6);
            sanitized = Ipv4Candidate.Replace(sanitized, RedactIpv4);
            sanitized = MacAddress.Replace(sanitized, Redacted);
            sanitized = EmailAddress.Replace(sanitized, Redacted);
            sanitized = PhoneNumber.Replace(sanitized, Redacted);
            sanitized = CoordinatePair.Replace(sanitized, "[REDACTED_COORDINATES]");
            return sanitized;
        }
        catch (RegexMatchTimeoutException)
        {
            // Fail closed rather than emit the original untrusted log value.
            return "[LOG_REDACTED: sanitization limit exceeded]";
        }
    }

    private static string RedactSensitiveAssignment(Match match)
    {
        var key = match.Groups["key"].Value;
        if (!IsSensitiveFieldName(key)) return match.Value;

        var value = match.Groups["value"].Value;
        var quote = value.StartsWith('"') ? '"' : value.StartsWith('\'') ? '\'' : '\0';
        return match.Groups["prefix"].Value + (quote == '\0' ? Redacted : $"{quote}{Redacted}{quote}");
    }

    /// <summary>
    /// Returns whether a structured log property name identifies a value that should never be emitted.
    /// </summary>
    public static bool IsSensitiveFieldName(string? fieldName)
    {
        if (string.IsNullOrWhiteSpace(fieldName)) return false;
        var normalized = string.Concat(fieldName.Where(char.IsLetterOrDigit)).ToLowerInvariant();
        return normalized.Equals("name", StringComparison.Ordinal)
            || SensitiveFieldSuffixes.Any(suffix => normalized.Equals(suffix, StringComparison.Ordinal)
            || normalized.EndsWith(suffix, StringComparison.Ordinal));
    }

    /// <summary>
    /// Installs a final-output redactor for Console.Out and Console.Error.
    /// Call before creating the host so the runtime logger provider captures these writers.
    /// </summary>
    public static void InstallConsoleRedaction()
    {
        if (Interlocked.Exchange(ref _consoleRedirectionInstalled, 1) != 0) return;
        Console.SetOut(new RedactingTextWriter(Console.Out));
        Console.SetError(new RedactingTextWriter(Console.Error));
    }

    private static string RedactIpv6(Match match)
    {
        var candidate = match.Value;
        var scopeSeparator = candidate.IndexOf('%');
        if (scopeSeparator >= 0) candidate = candidate[..scopeSeparator];
        return IPAddress.TryParse(candidate, out var address)
            && address.AddressFamily == AddressFamily.InterNetworkV6
                ? RedactedIp
                : match.Value;
    }

    private static string RedactIpv4(Match match) =>
        IPAddress.TryParse(match.Groups["address"].Value, out var address)
        && address.AddressFamily == AddressFamily.InterNetwork
            ? RedactedIp
            : match.Value;

    private static Regex CreateRegex(string pattern) => new(
        pattern,
        RegexOptions.CultureInvariant | RegexOptions.Compiled,
        RegexTimeout);

    private sealed class RedactingTextWriter(TextWriter inner) : TextWriter
    {
        private readonly object _lock = new();
        private readonly StringBuilder _pending = new();
        private bool _overflowed;

        public override Encoding Encoding => inner.Encoding;

        [AllowNull]
        public override string NewLine
        {
            get => inner.NewLine;
            set => inner.NewLine = value;
        }

        public override void Write(char value)
        {
            lock (_lock) AppendValue(value);
        }

        public override void Write(string? value)
        {
            if (value is null) return;
            lock (_lock) AppendValue(value);
        }

        public override void Write(char[] buffer, int index, int count)
        {
            ArgumentNullException.ThrowIfNull(buffer);
            lock (_lock) AppendValue(buffer.AsSpan(index, count));
        }

        public override void Write(ReadOnlySpan<char> buffer)
        {
            lock (_lock) AppendValue(buffer);
        }

        public override void WriteLine()
        {
            lock (_lock) FlushPendingLine();
        }

        public override void WriteLine(string? value)
        {
            lock (_lock)
            {
                if (value is not null) AppendValue(value);
                FlushPendingLine();
            }
        }

        public override void WriteLine(ReadOnlySpan<char> buffer)
        {
            lock (_lock)
            {
                AppendValue(buffer);
                FlushPendingLine();
            }
        }

        public override void Flush()
        {
            lock (_lock) inner.Flush();
        }

        private void FlushPendingLine()
        {
            if (_overflowed)
            {
                inner.WriteLine("[LOG_REDACTED: message exceeded sanitization limit]");
            }
            else
            {
                if (_pending.Length > 0 && _pending[^1] == '\r') _pending.Length--;
                inner.WriteLine(Sanitize(_pending.ToString()));
            }
            _pending.Clear();
            _overflowed = false;
            inner.Flush();
        }

        private void AppendValue(char value)
        {
            if (_overflowed) return;
            if (_pending.Length >= MaximumMessageCharacters)
            {
                _pending.Clear();
                _overflowed = true;
                return;
            }
            _pending.Append(value);
        }

        private void AppendValue(string value)
        {
            if (_overflowed) return;
            if (value.Length > MaximumMessageCharacters - _pending.Length)
            {
                _pending.Clear();
                _overflowed = true;
                return;
            }
            _pending.Append(value);
        }

        private void AppendValue(ReadOnlySpan<char> value)
        {
            if (_overflowed) return;
            if (value.Length > MaximumMessageCharacters - _pending.Length)
            {
                _pending.Clear();
                _overflowed = true;
                return;
            }
            _pending.Append(value);
        }
    }
}
