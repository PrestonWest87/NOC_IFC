using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Console;
using Microsoft.Extensions.Options;
using NocIfc.Infrastructure.Hosting;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class LoggingDefaultsTests
{
    [Fact]
    public void DefaultsQuietFrameworkLogsSelectTheRedactingFormatterAndYieldToLaterSources()
    {
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings());
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?> { ["Logging:LogLevel:Default"] = "Debug" });
        LoggingDefaults.Apply(builder);

        Assert.Equal("Debug", builder.Configuration["Logging:LogLevel:Default"]);
        Assert.Equal("Warning", builder.Configuration["Logging:LogLevel:Microsoft"]);
        Assert.Equal("Warning", builder.Configuration["Logging:LogLevel:System.Net.Http.HttpClient"]);
        Assert.Equal(RedactingConsoleFormatter.FormatterName, builder.Configuration["Logging:Console:FormatterName"]);
        using var host = builder.Build();
        Assert.Contains(host.Services.GetServices<ConsoleFormatter>(), formatter => formatter.Name == RedactingConsoleFormatter.FormatterName);
    }

    [Theory]
    [InlineData("connect to 10.20.30.40:8443 failed", "connect to [ip]:8443 failed")]
    [InlineData("peer fe80::1ff:fe23:4567:890a reset", "peer [ip] reset")]
    [InlineData("from 2001:db8::8a2e:370:7334", "from [ip]")]
    [InlineData("Authorization: Bearer abc.DEF-123_xyz", "Authorization: [redacted] [redacted]")]
    [InlineData("GET /ws?token=s3cr3t&site=1", "GET /ws?token=[redacted]&site=1")]
    [InlineData("{\"password\":\"hunter2\",\"user\":\"pat\"}", "{\"password\":\"[redacted]\",\"user\":\"pat\"}")]
    [InlineData("api_key=AKIA1234 sent", "api_key=[redacted] sent")]
    [InlineData("smtp://relay:p4ss@mail.example.net:587", "smtp://[redacted]@mail.example.net:587")]
    [InlineData("550 rejected <pat.lee@example.com>", "550 rejected <[email]>")]
    [InlineData("call 501-555-0101 now", "call [phone] now")]
    [InlineData("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_part", "jwt [redacted]")]
    [InlineData("session dGhpcyBpcyBhIHJhbmRvbSB0b2tlbiB2YWx1ZTE_-x", "session [redacted]")]
    public void RedactsSensitiveValues(string input, string expected) => Assert.Equal(expected, LogRedactor.Redact(input));

    [Theory]
    [InlineData("backup_id=3f2a9c4be1d04c7f9a6b2d8e5f1c0a7b elapsed_ms=120")]
    [InlineData("at 16:43:08 the job started")]
    [InlineData("System.Net.Http, Version=10.0.0.0, Culture=neutral")]
    [InlineData("at SendWithVersionDetectionAndRetryAsync(HttpRequestMessage request)")]
    [InlineData("Applied EF migration 20261209162137_AddAlertTriggerDaily.")]
    [InlineData("password reset request expired")]
    [InlineData("stage_id=stage-6b4f8c2cacc84f12945bd4a88cef1d6b.nocbackup")]
    [InlineData("filename=noc-ifc-pre-restore-20261209T170610Z-0be0bec569a64a4d818fbf0e3d190bc3.nocbackup")]
    public void KeepsOperationalDetail(string input) => Assert.Equal(input, LogRedactor.Redact(input));

    [Fact]
    public void FormatterWritesOneRedactedLineThenTheRedactedException()
    {
        var options = new StaticOptions(new ConsoleFormatterOptions { TimestampFormat = null });
        var formatter = new RedactingConsoleFormatter(options);
        using var writer = new StringWriter();
        var exception = new InvalidOperationException("host 192.168.1.20 refused");
        formatter.Write(
            new LogEntry<string>(LogLevel.Warning, "NocIfc.Test", new EventId(7), "sent to ops@example.com\nsecond line", exception, (state, _) => state),
            null, writer);

        var lines = writer.ToString().Split(Environment.NewLine);
        Assert.Equal("warn: NocIfc.Test[7] sent to [email] second line", lines[0]);
        Assert.Equal("System.InvalidOperationException: host [ip] refused", lines[1]);
        Assert.DoesNotContain("192.168", writer.ToString());
    }

    private sealed class StaticOptions(ConsoleFormatterOptions value) : IOptionsMonitor<ConsoleFormatterOptions>
    {
        public ConsoleFormatterOptions CurrentValue => value;
        public ConsoleFormatterOptions Get(string? name) => value;
        public IDisposable? OnChange(Action<ConsoleFormatterOptions, string?> listener) => null;
    }
}
