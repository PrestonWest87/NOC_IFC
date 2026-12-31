# `NocIfc.Api/Contracts/LoginResponse.cs`

**Source:** [`src/NocIfc.Api/Contracts/LoginResponse.cs`](../../../../src/NocIfc.Api/Contracts/LoginResponse.cs)

## Sanitized response types

`LoginUserResponse.From(LoginUser)` maps the current identity/profile, account type, email/recovery status, activity timestamps, `clock_24h` (24-hour clock preference), assigned `roles`, effective `permissions` (IDs), `allowed_site_types`, and `favorites` (`[{to, path, tab}]`) to the stable API contract. `LoginResponse` wraps that user object with the opaque session `token`; shadow preview replaces role and permission fields with the selected roles' effective access.

The DTO deliberately has no password hash, reset/invite/recovery token, or database session row. Token creation and current grant resolution are separate application/persistence behaviors. Properties retain explicit snake_case field names, including `email_normalized` and `recovery_email_status`; consumers rely on these names for login/session bootstrap. See [`AuthenticationController`](../Controllers/AuthenticationController.md) and [authentication API](../../../reference/API.md).
