# `NocIfc.Infrastructure/Hosting/LogRedactor.cs`

**Source:** [`src/NocIfc.Infrastructure/Hosting/LogRedactor.cs`](../../../../src/NocIfc.Infrastructure/Hosting/LogRedactor.cs)

## Purpose

`Redact(text)` scrubs log text before [`RedactingConsoleFormatter`](RedactingConsoleFormatter.md) writes it. It runs on every message and exception the API, Worker, Webhook, and Migrator log.

## Rules (applied in this order)

| Removes | Example in | Example out |
|---|---|---|
| Credentials in URLs | `smtp://relay:p4ss@mail.example.net` | `smtp://[redacted]@mail.example.net` |
| `Bearer`/`Basic` values | `Bearer abc.DEF-123` | `Bearer [redacted]` |
| JWTs | `eyJ….eyJ….sig` | `[redacted]` |
| Values of secret-named fields (`token`, `access_token`, `refresh_token`, `id_token`, `api_key`/`apikey`, `password`/`passwd`/`pwd`, `secret`, `client_secret`, `authorization`, `cookie`, `set-cookie`, `session`/`session_id`) after `=` or `:`, quoted or not | `/ws?token=s3cr3t`, `"password":"x"` | `/ws?token=[redacted]`, `"password":"[redacted]"` |
| Email addresses | `pat.lee@example.com` | `[email]` |
| IPv4 addresses (ports kept) | `10.20.30.40:8443` | `[ip]:8443` |
| IPv6 addresses (colon groups containing `::` or a hex letter) | `fe80::1ff:fe23:4567:890a` | `[ip]` |
| North American phone numbers with separators | `501-555-0101` | `[phone]` |
| Token-shaped strings: 32+ URL-safe characters that are not pure hex and switch character kind on at least 40% of adjacent characters | a 43-character session token | `[redacted]` |

## Kept on purpose

- 32-character hex ids (backup, restore, and operation ids) and hex hashes, so logs stay traceable.
- Clock times such as `16:43:08`, assembly versions such as `Version=10.0.0.0`, EF migration names, and long .NET method names in stack traces.
- Words like "password reset" that are not followed by `=` or `:`.

## Limits

These are pattern rules. About 0.1% of bare random tokens fall under the 40% threshold (a token next to a key name is still caught by the secret-field rule). Usernames, site names, and free text are not recognized as personal data. Phone numbers outside the North American format are not matched.
