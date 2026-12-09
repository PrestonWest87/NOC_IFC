# `NocIfc.Infrastructure/Hosting/LoggingDefaults.cs`

**Source:** [`src/NocIfc.Infrastructure/Hosting/LoggingDefaults.cs`](../../../../src/NocIfc.Infrastructure/Hosting/LoggingDefaults.cs)

## Purpose

Shared logging configuration for the four hosts. The API, Worker, Webhook, and Migrator each call `LoggingDefaults.Apply(builder)` right after creating their builder. It inserts the configuration defaults below and registers [`RedactingConsoleFormatter`](RedactingConsoleFormatter.md).

## Defaults

| Setting | Value | Why |
|---|---|---|
| `Logging:LogLevel:Default` | `Information` | Application events (jobs, migrations, escalations) stay visible. |
| `Logging:LogLevel:Microsoft` | `Warning` | Hides the ASP.NET Core request pipeline (seven lines per request) and EF Core command logs. nginx in the `web` container already logs requests. |
| `Logging:LogLevel:Microsoft.Hosting.Lifetime` | `Information` | Keeps the startup and shutdown lines. |
| `Logging:LogLevel:System.Net.Http.HttpClient` | `Warning` | Hides four lines per outbound feed, weather, and telemetry request. |
| Console formatter | `redacted`, UTC timestamp `yyyy-MM-ddTHH:mm:ss.fffZ` | One timestamped line per entry, so interleaved `docker compose logs` stay readable, with sensitive values scrubbed by [`LogRedactor`](LogRedactor.md). Exception stack traces follow on later lines, also scrubbed. |

## Overriding

The defaults are inserted as the first (lowest-priority) configuration source, so an `appsettings*.json` file or environment variable wins. Examples for `.env` or a Compose `environment` block:

```bash
Logging__LogLevel__Default=Debug                  # everything at Debug
Logging__LogLevel__Microsoft.AspNetCore=Information # bring back per-request logs
Logging__LogLevel__System.Net.Http.HttpClient=Information # trace outbound HTTP calls
```

`Logging__Console__FormatterName=simple` switches back to .NET's unredacted formatter. Use it only for short local debugging, never where logs are collected or shared.
