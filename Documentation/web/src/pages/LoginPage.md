# LoginPage.tsx

**Source:** [`web/src/pages/LoginPage.tsx`](../../../../web/src/pages/LoginPage.tsx)

Sign-in page at `#/login`, outside the app shell. `#/forgot-password` renders the same page with the password-reset request in the form panel. Uses the browser's saved theme, so it follows the operator's last light/dark choice.

## Layout

The page uses [`AuthLayout`](../components/AuthLayout.md), the shared signed-out frame with branding, a form panel, and a restricted-system notice over a decorative backdrop.

The form panel shows "Sign in to your workspace", username and password fields (`Field`/`Input`), a **Forgot password?** link, and a full-width **Sign in** button with a loading state. The link replaces the form with the password-reset request. If `GET /auth/microsoft/status` reports SSO enabled, the panel also shows **Continue with Microsoft**.

## Sign-in flow

1. The username field is focused on load; fields use `autocomplete="username"` and `current-password` for password managers.
2. Submitting calls `login(username, password)` from `AuthContext`.
3. On success, navigates to `homePath(user)`: the first navigation route whose page permission the user holds, or `/account` when none.
4. On failure, shows an inline danger `Notice`: "Invalid credentials" for a 401, otherwise `getApiErrorMessage`. A form error stays inline next to the fields rather than as a toast.
5. Microsoft sign-in navigates to `/api/v1/auth/microsoft/start`. The public `/sso/callback` page exchanges a linked user's short-lived code with its browser-binding cookie or asks the user to confirm an existing NOC username/password once. It stores the normal NOC API session and routes to `homePath`; Microsoft email is not used for account lookup.

## Password-reset request

**Forgot password?** navigates to `#/forgot-password`, passing the username typed so far in router state; the form panel fades to the reset view while the brand and notice panel stay put. The URL keeps the view addressable and the browser Back button returns to sign-in.

1. **Back to sign in**, the "Reset your password" heading, and one **Username or recovery email** field (prefilled, at most 254 characters), with a note that accounts without an approved recovery email, including display accounts, are reset by an administrator.
2. **Request reset** posts `{ identifier }` to `POST /auth/request-password-reset`. Errors show as an inline danger `Notice`.
3. On success, the form is replaced by a **Request received** confirmation (`role="status"`). The server's generic message never reveals whether the account exists. The confirmation explains that an administrator will review the request. If approved, the user gets a single-use email link that is valid for 60 minutes. Otherwise, recovery requires administrator assistance.

Sets `document.title` to "IFC · Sign in", or "IFC · Reset password" in the reset view.
