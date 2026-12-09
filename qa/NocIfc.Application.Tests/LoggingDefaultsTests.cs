using Microsoft.Extensions.Configuration;
using NocIfc.Infrastructure.Hosting;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class LoggingDefaultsTests
{
    [Fact]
    public void DefaultsQuietFrameworkLogsAndYieldToLaterSources()
    {
        var builder = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Logging:LogLevel:Default"] = "Debug" });
        LoggingDefaults.Apply(builder);
        var configuration = builder.Build();

        Assert.Equal("Debug", configuration["Logging:LogLevel:Default"]);
        Assert.Equal("Warning", configuration["Logging:LogLevel:Microsoft"]);
        Assert.Equal("Warning", configuration["Logging:LogLevel:System.Net.Http.HttpClient"]);
        Assert.Equal("true", configuration["Logging:Console:FormatterOptions:SingleLine"]);
    }
}
