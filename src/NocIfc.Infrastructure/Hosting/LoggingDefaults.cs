using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;

namespace NocIfc.Infrastructure.Hosting;

/// <summary>
/// Shared logging defaults for the API, Worker, Webhook, and Migrator: one timestamped UTC line per entry, application
/// logs at Information, and framework chatter (ASP.NET Core request pipeline, EF Core, HttpClient handlers) at Warning.
/// The defaults are added as the lowest-priority configuration source, so appsettings files and environment variables
/// such as <c>Logging__LogLevel__Default=Debug</c> or <c>Logging__LogLevel__Microsoft.AspNetCore=Information</c> override them.
/// </summary>
public static class LoggingDefaults
{
    public static readonly IReadOnlyDictionary<string, string?> Values = new Dictionary<string, string?>
    {
        ["Logging:LogLevel:Default"] = "Information",
        ["Logging:LogLevel:Microsoft"] = "Warning",
        ["Logging:LogLevel:Microsoft.Hosting.Lifetime"] = "Information",
        ["Logging:LogLevel:System.Net.Http.HttpClient"] = "Warning",
        ["Logging:Console:FormatterName"] = "simple",
        ["Logging:Console:FormatterOptions:SingleLine"] = "true",
        ["Logging:Console:FormatterOptions:IncludeScopes"] = "false",
        ["Logging:Console:FormatterOptions:TimestampFormat"] = "yyyy-MM-ddTHH:mm:ss.fffZ ",
        ["Logging:Console:FormatterOptions:UseUtcTimestamp"] = "true",
    };

    public static void Apply(IConfigurationBuilder configuration) =>
        configuration.Sources.Insert(0, new MemoryConfigurationSource { InitialData = Values });
}
