using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;

namespace NocIfc.Infrastructure.Hosting;

/// <summary>
/// Shared logging for the API, Worker, Webhook, and Migrator: one timestamped UTC line per entry through
/// <see cref="RedactingConsoleFormatter"/>, application logs at Information, and framework chatter (ASP.NET Core request
/// pipeline, EF Core, HttpClient handlers) at Warning. The values are added as the lowest-priority configuration source,
/// so appsettings files and environment variables such as <c>Logging__LogLevel__Default=Debug</c> override them.
/// </summary>
public static class LoggingDefaults
{
    public static readonly IReadOnlyDictionary<string, string?> Values = new Dictionary<string, string?>
    {
        ["Logging:LogLevel:Default"] = "Information",
        ["Logging:LogLevel:Microsoft"] = "Warning",
        ["Logging:LogLevel:Microsoft.Hosting.Lifetime"] = "Information",
        ["Logging:LogLevel:System.Net.Http.HttpClient"] = "Warning",
        ["Logging:Console:FormatterName"] = RedactingConsoleFormatter.FormatterName,
        ["Logging:Console:FormatterOptions:TimestampFormat"] = "yyyy-MM-ddTHH:mm:ss.fffZ ",
        ["Logging:Console:FormatterOptions:UseUtcTimestamp"] = "true",
    };

    public static void Apply(IHostApplicationBuilder builder)
    {
        builder.Configuration.Sources.Insert(0, new MemoryConfigurationSource { InitialData = Values });
        builder.Logging.AddConsoleFormatter<RedactingConsoleFormatter, ConsoleFormatterOptions>();
    }
}
