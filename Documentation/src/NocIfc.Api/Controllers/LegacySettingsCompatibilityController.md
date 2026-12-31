# `NocIfc.Api/Controllers/LegacySettingsCompatibilityController.cs`

**Source:** [`src/NocIfc.Api/Controllers/LegacySettingsCompatibilityController.cs`](../../../../src/NocIfc.Api/Controllers/LegacySettingsCompatibilityController.cs)

## Compatibility endpoint

Provides `GET /api/v1/settings/users` for older frontend/consumer code. It requires the Users & Roles tab and `identity.users.manage`, then maps the same sanitized `UserDirectoryQueries` result to the shared user response DTO. It does not expose hashes, session tokens, or request capabilities.

This route is intentionally retained alongside `/api/v1/user-admin/users`; new integrations should use the feature-scoped endpoint. Keep both permission contracts synchronized while the alias remains supported. See [API compatibility routes](../../../reference/API.md).
