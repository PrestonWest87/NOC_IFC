# `SensitiveDataLogSanitizer`

**Source:** [`src/NocIfc.Infrastructure/Logging/SensitiveDataLogSanitizer.cs`](../../../../src/NocIfc.Infrastructure/Logging/SensitiveDataLogSanitizer.cs)

Redacts common credentials and personal or network identifiers from rendered log text. It recognizes sensitive field names and assignments, cookie headers, URL user information, bearer/basic authorization values, JWT-like and common provider secret formats, IP and MAC addresses, email addresses, phone numbers, and coordinate pairs.

`Sanitize` refuses to return a message over one million characters and returns a redaction marker if a regular expression exceeds its 100 ms timeout. This fails closed for the supplied text; it cannot guarantee detection of every secret or identifier format.

`InstallConsoleRedaction` is idempotent and wraps `Console.Out` and `Console.Error` with a sanitizing writer for direct console output. The API, Worker, Webhook, and Migrator call it during startup. Structured `ILogger` events use [`SanitizingConsoleLoggerProvider`](SanitizingConsoleLoggerProvider.md), which also redacts values by property name before rendering.
