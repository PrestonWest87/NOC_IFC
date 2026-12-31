# `SanitizingConsoleLoggerProvider`

**Source:** [`src/NocIfc.Infrastructure/Logging/SanitizingConsoleLoggerProvider.cs`](../../../../src/NocIfc.Infrastructure/Logging/SanitizingConsoleLoggerProvider.cs)

Custom `ILoggerProvider` that sanitizes each rendered log event before writing it to a process console. It handles the message, structured properties, scopes, category and event names, and exception text. If a structured property name is sensitive, its value is redacted and the same raw value is removed from the rendered message before the general text sanitizer runs.

The provider writes `Warning` and higher levels to standard error and lower levels to standard output. It includes a UTC timestamp, level, category, event ID/name, safe properties, scopes, and sanitized exception text. `SetScopeProvider` supports the framework's external scope provider. The provider does not persist logs or replace retention/access controls on the container log destination.

Text and field-name rules are centralized in [`SensitiveDataLogSanitizer`](SensitiveDataLogSanitizer.md); API, Worker, Webhook, and Migrator startup install the shared console redaction boundary.
