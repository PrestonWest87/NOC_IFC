# LoginPage.tsx

**Source:** [`web/src/pages/LoginPage.tsx`](../../../../web/src/pages/LoginPage.tsx)

Sign-in page at `#/login`, outside the app shell. Uses the browser's saved theme, so it follows the operator's last light/dark choice.

## Layout

A bordered two-panel frame centered on the canvas, sized for widescreen displays (max width 1420px, 1640px at `3xl`, 1920px at `4xl`; height capped at 760px, or 900px at `4xl`). 

- **Left panel (form):** the NOC Intelligence / Fusion Center brand above the "Sign in to your workspace" heading, username and password fields (`Field`/`Input`), a **Forgot password?** link to `#/forgot-password`, and a full-width **Sign in** button with a loading state.
- **Right panel (notice):** the restricted-system notice, centered over `AnalyticsBackdrop`, a minimal decorative SVG (dot grid, guide lines, low bar columns, and two trend lines, faded toward the edges) drawn in theme colors, so it follows every theme and needs no external image request.
- **Phones:** the panels stack with the notice first, so it is read before signing in.

## Restricted-system notice

Rendered as `<section role="note" aria-label="Restricted system notice">` with an amber left rule. Its wording is fixed and must not change without approval:

> RESTRICTED SYSTEM — AUTHORIZED USE ONLY
>
> This system is for authorized users only. Access and activity may be monitored, recorded, and audited. By accessing this system, you consent to such monitoring. Unauthorized use is prohibited and may result in disciplinary action and civil or criminal penalties.

## Sign-in flow

1. The username field is focused on load; fields use `autocomplete="username"` and `current-password` for password managers.
2. Submitting calls `login(username, password)` from `AuthContext`.
3. On success, navigates to the first page in `user.allowed_pages` (via `PAGE_ROUTE_MAP`), or `/`.
4. On failure, shows an inline danger `Notice`: "Invalid credentials" for a 401, otherwise `getApiErrorMessage`. A form error stays inline next to the fields rather than as a toast.

Sets `document.title` to "Sign in · NOC Intelligence Fusion Center".
