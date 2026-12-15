# Page: `VerifyRecoveryEmailPage`

**Source:** `web/src/pages/VerifyRecoveryEmailPage.tsx`

**Route:** `/verify-email?token=<token>` (public; the link is emailed after a user administrator approves a recovery-email change). Renders inside [`AuthLayout`](../components/AuthLayout.md). Sets `document.title` to "IFC · Verify recovery email".

- On load, sends the token to `GET /auth/verify-recovery-email` through React Query (no retry, cached for the page's life), so the single-use token is sent once even when React mounts the page twice in development. Skeletons show meanwhile.
- **Success**: calls `signalAuthUserRefresh()` (other tabs) and `refreshUser()`, then shows **Recovery email verified** with the server's message and how password resets will use the address. The next step is **Continue to <start page>** when the browser is signed in (`homePath(user)`), otherwise **Sign in**.
- **Missing, used, or expired token**: **This verification link can't be used**, with the server's message and how to resend the link from Account settings, and a link back to the workspace or to sign-in.

The token is not exposed beyond the request URL.
