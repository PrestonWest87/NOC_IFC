# `NocIfc.Infrastructure/Hosting/RedactingConsoleFormatter.cs`

**Source:** [`src/NocIfc.Infrastructure/Hosting/RedactingConsoleFormatter.cs`](../../../../src/NocIfc.Infrastructure/Hosting/RedactingConsoleFormatter.cs)

## Purpose

The console formatter named `redacted`, registered and selected by [`LoggingDefaults`](LoggingDefaults.md) for all four hosts.

## Output

```
2026-12-09T16:43:08.821Z warn: NocIfc.Worker.SchedulerWorker[0] Scheduled job telemetry_sync failed reaching an external service: …
```

- Optional timestamp from `Logging:Console:FormatterOptions:TimestampFormat` (UTC when `UseUtcTimestamp` is true), then the .NET level abbreviation (`trce`, `dbug`, `info`, `warn`, `fail`, `crit`), category, and event id.
- The message passes through [`LogRedactor`](LogRedactor.md) and line breaks become spaces, so each entry starts on one line.
- An exception's full text, also redacted, follows on the next lines.
- Scopes are not written.
