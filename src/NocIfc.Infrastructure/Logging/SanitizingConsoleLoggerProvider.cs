using System.Collections;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace NocIfc.Infrastructure.Logging;

/// <summary>
/// Console provider that redacts structured property values before rendering messages,
/// scopes, and exceptions, then applies the final text sanitizer at the output boundary.
/// </summary>
public sealed class SanitizingConsoleLoggerProvider : ILoggerProvider, ISupportExternalScope
{
    private readonly TextWriter _standardOutput;
    private readonly TextWriter _standardError;
    private IExternalScopeProvider _scopeProvider = new LoggerExternalScopeProvider();

    public SanitizingConsoleLoggerProvider()
        : this(Console.Out, Console.Error)
    {
    }

    public SanitizingConsoleLoggerProvider(TextWriter standardOutput, TextWriter standardError)
    {
        _standardOutput = standardOutput;
        _standardError = standardError;
    }

    public ILogger CreateLogger(string categoryName) => new SanitizingConsoleLogger(this, categoryName);

    public void SetScopeProvider(IExternalScopeProvider scopeProvider) =>
        Volatile.Write(ref _scopeProvider, scopeProvider);

    public void Dispose() { }

    private void Write<TState>(
        string categoryName,
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        var message = formatter(state, exception) ?? string.Empty;
        var properties = FormatState(state, rawValue =>
        {
            if (!string.IsNullOrEmpty(rawValue))
            {
                message = message.Replace(rawValue, "[REDACTED]", StringComparison.Ordinal);
            }
        });
        var scopes = new List<string>();
        Volatile.Read(ref _scopeProvider).ForEachScope(
            (scope, destination) =>
            {
                var formatted = FormatState(scope, null);
                if (!string.IsNullOrWhiteSpace(formatted)) destination.Add(formatted);
            },
            scopes);

        var output = new StringBuilder();
        output.Append(DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture))
            .Append(' ')
            .Append(logLevel.ToString().ToUpperInvariant())
            .Append(' ')
            .Append(SensitiveDataLogSanitizer.Sanitize(categoryName));
        if (eventId.Id != 0) output.Append(" [").Append(eventId.Id).Append(']');
        if (!string.IsNullOrWhiteSpace(eventId.Name))
        {
            output.Append(" (").Append(SensitiveDataLogSanitizer.Sanitize(eventId.Name)).Append(')');
        }
        output.Append(": ").Append(SensitiveDataLogSanitizer.Sanitize(message));

        if (!string.IsNullOrWhiteSpace(properties)) output.Append(" | ").Append(properties);
        if (scopes.Count > 0) output.Append(" | scopes: ").Append(string.Join(" => ", scopes));
        if (exception is not null)
        {
            output.AppendLine().Append(SensitiveDataLogSanitizer.Sanitize(exception.ToString()));
        }

        var destination = logLevel >= LogLevel.Warning ? _standardError : _standardOutput;
        destination.WriteLine(output.ToString());
    }

    private static string FormatState(object? state, Action<string>? replaceInMessage)
    {
        if (state is not IEnumerable<KeyValuePair<string, object?>> properties)
        {
            return SensitiveDataLogSanitizer.Sanitize(ToText(state));
        }

        var formatted = new List<string>();
        foreach (var property in properties)
        {
            if (string.Equals(property.Key, "{OriginalFormat}", StringComparison.Ordinal)) continue;

            var rawValue = ToText(property.Value);
            var safeListenerAddress = string.Equals(property.Key, "Address", StringComparison.OrdinalIgnoreCase)
                && rawValue.StartsWith("http://+:", StringComparison.OrdinalIgnoreCase);
            var sensitive = !safeListenerAddress && SensitiveDataLogSanitizer.IsSensitiveFieldName(property.Key);
            if (sensitive) replaceInMessage?.Invoke(rawValue);
            var safeValue = sensitive
                ? "[REDACTED]"
                : SensitiveDataLogSanitizer.Sanitize(rawValue);
            formatted.Add($"{SensitiveDataLogSanitizer.Sanitize(property.Key)}={safeValue}");
        }
        return string.Join(", ", formatted);
    }

    private static string ToText(object? value)
    {
        if (value is null) return string.Empty;
        if (value is string text) return text;
        if (value is JsonElement json) return json.GetRawText();
        if (value is IDictionary or IEnumerable<KeyValuePair<string, object?>>)
        {
            try
            {
                return JsonSerializer.Serialize(value);
            }
            catch (Exception)
            {
                // Fall through to the object's own display value.
            }
        }
        return value.ToString() ?? string.Empty;
    }

    private sealed class SanitizingConsoleLogger(
        SanitizingConsoleLoggerProvider provider,
        string categoryName) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull =>
            Volatile.Read(ref provider._scopeProvider).Push(state);

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel)) return;
            provider.Write(categoryName, logLevel, eventId, state, exception, formatter);
        }
    }
}
