# AuthLayout.tsx

**Source:** [`web/src/components/AuthLayout.tsx`](../../../../web/src/components/AuthLayout.tsx)

Frame and shared pieces for the signed-out screens: [sign-in and password-reset request](../pages/LoginPage.md), [registration](../pages/RegistrationPage.md), [password reset](../pages/ResetPasswordPage.md), and [recovery-email verification](../pages/VerifyRecoveryEmailPage.md). Uses the browser's saved theme.

## `AuthLayout({ children })`

A bordered two-panel card centered on the canvas, sized for widescreen displays (max width 1420px, 1640px at `3xl`, 1920px at `4xl`; height capped at 760px, or 900px at `4xl`).

- **Left panel (form):** organization/application names and the configured favicon (or fallback mark) from public `GET /system/branding`, then `children`. Defaults are used while loading or if the branding request fails. Content is vertically centered and scrolls within the panel when taller than the card (`justify-center-safe`, `overflow-y-auto` on large screens), as the registration form can be.
- **Right panel (notice):** the restricted-system notice, centered over `AnalyticsBackdrop`, a decorative SVG (dot grid, guide lines, low bar columns, and two trend lines, faded toward the edges) drawn in theme colors, so it follows every theme and needs no external image request.
- **Phones:** the panels stack with the notice first, so it is read before signing in.

## Restricted-system notice

Rendered as `<section role="note" aria-label="Restricted system notice">` with an amber left rule. Its wording is fixed and must not change without approval:

> RESTRICTED SYSTEM — AUTHORIZED USE ONLY
>
> This system is for authorized users only. Access and activity may be monitored, recorded, and audited. By accessing this system, you consent to such monitoring. Unauthorized use is prohibited and may result in disciplinary action and civil or criminal penalties.

## Shared pieces

| Export | Use |
|---|---|
| `AuthHeading({ title, description })` | The screen's `h1` and a one-line explanation. |
| `AuthMessage({ icon, tone, title, description, children, action })` | Outcome screen in the form panel: a toned icon (`success`, `danger`, `info`), heading, message, optional body between rules, and the next step. `danger` is announced with `role="alert"`, the rest with `role="status"`. Used for reset request received, password updated, recovery email verified, and invalid invitation, reset, or verification links. |
| `NewPasswordFields({ password, confirm, onPassword, onConfirm, username?, label? })` | New password and confirmation side by side, with length and mismatch errors as the user types. `username` adds a hidden field so password managers save the password under that account. Callers keep submit disabled until `password.length >= MIN_PASSWORD && password === confirm`. |
| `MIN_PASSWORD` | 12, the API's minimum password length. |
| `AUTH_LINK` | Class string for accent text links (**Back to sign in**, **Request a new link**). |
