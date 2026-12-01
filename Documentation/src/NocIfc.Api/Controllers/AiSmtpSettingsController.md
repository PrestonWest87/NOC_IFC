# `NocIfc.Api/Controllers/AiSmtpSettingsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/AiSmtpSettingsController.cs`](../../../../src/NocIfc.Api/Controllers/AiSmtpSettingsController.cs)

## Routes

This controller preserves legacy AI/SMTP paths while the current Settings UI uses shared Application Settings services:

- `GET /api/v1/settings/config` requires the Settings & Admin page and AI & SMTP tab; returns provider/profile configuration through a response DTO with secrets represented as presence flags.
- `POST /api/v1/admin/config` is administrator-only and persists supplied AI/SMTP fields through `AiSmtpSettingsCommands`; argument errors return 400.
- `POST /api/v1/admin/config/test-email` is administrator-only and sends a test through the saved active sender. Success returns 200; delivery failure returns 502; invalid test input returns 422.

The write/test routes intentionally retain administrator-only compatibility behavior rather than using the newer `Action: Manage Application Settings` editor grants. Secret masking, provider switch key-clearing, saved sender selection, and SMTP/Gmail behavior are in the command/sender layers. See [AI/SMTP API](../../../API.md) and [`SqliteEmailSender`](../../NocIfc.Infrastructure/Email/SqliteEmailSender.md).
