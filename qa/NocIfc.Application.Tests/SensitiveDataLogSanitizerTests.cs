using Microsoft.Extensions.Logging;
using NocIfc.Infrastructure.Logging;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SensitiveDataLogSanitizerTests
{
    [Fact]
    public void RedactsNetworkIdentifiersAndKeepsUsefulStatusContext()
    {
        const string message = "provider returned status=503 from 192.168.10.24 and [2001:db8::1]:443";

        var sanitized = SensitiveDataLogSanitizer.Sanitize(message);

        Assert.Contains("status=503", sanitized, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_IP]", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.10.24", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("2001:db8::1", sanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void RedactsCredentialsPersonalDataAndAddressQueryParameters()
    {
        const string message = "Authorization: Bearer abcdef123456 api_key=secret-value password='super-secret' "
            + "contact=operator@example.test phone=+1-501-555-0142 "
            + "url=https://user:pass@provider.test/?SingleLine=123%20Main%20Street&token=query-secret";

        var sanitized = SensitiveDataLogSanitizer.Sanitize(message);

        Assert.DoesNotContain("abcdef123456", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-value", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("super-secret", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("operator@example.test", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("501-555-0142", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("user:pass", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("123%20Main%20Street", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("query-secret", sanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void RedactsTokensAndPreciseCoordinatePairs()
    {
        const string message = "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature "
            + "geo -92.323500,34.675500 mac=00:11:22:33:44:55";

        var sanitized = SensitiveDataLogSanitizer.Sanitize(message);

        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("-92.323500,34.675500", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("00:11:22:33:44:55", sanitized, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_COORDINATES]", sanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void ConsoleLoggerRedactsStructuredValuesBeforeWritingFormattedMessages()
    {
        using var standardOutput = new StringWriter();
        using var standardError = new StringWriter();
        using var provider = new SanitizingConsoleLoggerProvider(standardOutput, standardError);
        var logger = provider.CreateLogger("NocIfc.Test");
        var state = new Dictionary<string, object?>
        {
            ["AccessToken"] = "private-token-value",
            ["UserEmail"] = "operator@example.test",
            ["RemoteAddress"] = "192.168.10.24",
            ["StatusCode"] = 503,
        };

        using (logger.BeginScope(new Dictionary<string, object?> { ["RefreshToken"] = "scope-only-secret" }))
        {
            logger.Log(LogLevel.Information, new EventId(0), state, null,
                static (_, _) => "Fetch completed; status=503.");
        }

        var output = standardOutput.ToString();
        Assert.Contains("status=503", output, StringComparison.Ordinal);
        Assert.DoesNotContain("private-token-value", output, StringComparison.Ordinal);
        Assert.DoesNotContain("scope-only-secret", output, StringComparison.Ordinal);
        Assert.DoesNotContain("operator@example.test", output, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.10.24", output, StringComparison.Ordinal);
        Assert.Contains("AccessToken=[REDACTED]", output, StringComparison.Ordinal);
    }
}
