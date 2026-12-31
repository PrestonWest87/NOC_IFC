# `NocIfc.Api/Contracts/LoginRequest.cs`

**Source:** [`src/NocIfc.Api/Contracts/LoginRequest.cs`](../../../../src/NocIfc.Api/Contracts/LoginRequest.cs)

## Request records

This file defines the explicit JSON-boundary models for login/theme/profile/password-recovery inputs:

| Type | JSON fields | Use |
|---|---|---|
| `LoginRequest` | `username`, `password` | `POST /auth/login`; nullable so the controller can return FastAPI-style per-field 422 errors, including empty body. |
| `ThemeRequest` | `theme` | Authenticated theme preference update. |
| `ClockFormatRequest` | `clock_24h` | Authenticated clock-format preference update. |
| `FavoritesRequest` | `favorites` (`FavoriteViewBody`: `to`, `path`, `tab`) | Authenticated replacement of the sidebar Starred list; `FavoriteViewBody` is also the `favorites` item shape in `LoginUserResponse`. |
| `ProfileUpdateRequest` | `full_name`, `job_title`, `contact_info`, `default_shift`, `old_password`, `new_password` | Self-service profile and optional password update; omitted strings default to empty. |
| `PasswordResetRequestBody` | `identifier` | Public, anti-enumerating reset request (username or approved email). |
| `PasswordResetCompletionRequest` | `token`, `new_password` | Public one-time reset capability completion. |
| `RecoveryEmailRequest` | `email` | Authenticated pending recovery-address request. |

`JsonPropertyName` locks the snake_case wire names independently of global serializer settings. These DTOs do not enforce minimum password/email rules; `AuthenticationService`/recovery commands do. See [authentication API](../../../reference/API.md).
