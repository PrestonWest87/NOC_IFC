# `safeConsole`

**Source:** [`web/src/utils/safeConsole.ts`](../../../../web/src/utils/safeConsole.ts)

Wraps common browser console methods so string messages and structured values are sanitized before they are logged. It redacts values associated with sensitive field names and attempts to remove common credentials, identifiers, contact details, IP/MAC addresses, and coordinate pairs from rendered text.

[`main.tsx`](../../../../web/src/main.tsx) imports this module before mounting React, so the wrapper applies across the client. A browser method that cannot be replaced is left unchanged.

Structured objects are processed with bounds for nesting and collection size. The sanitizer handles common values such as errors, headers, URLs, maps, and sets; it marks circular references and falls back to a redaction marker when an object cannot be processed or a message exceeds the configured limit.

This is a best-effort client-side logging safeguard, not a guarantee that every sensitive value is detected. Do not send secrets or unnecessary personal data to the console. Server logs use the separate .NET sanitizer described in [`SensitiveDataLogSanitizer`](../../../src/NocIfc.Infrastructure/Logging/SensitiveDataLogSanitizer.md).
