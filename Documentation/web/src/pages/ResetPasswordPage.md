# Page: `ResetPasswordPage`

**Source:** `web/src/pages/ResetPasswordPage.tsx`

**Route:** `/reset-password?token=<single-use token>` (public; the link is emailed after an administrator approves a reset request). Renders inside [`AuthLayout`](../components/AuthLayout.md). Sets `document.title` to "IFC · Choose a new password".

1. **Choose a new password**: **Back to sign in**, a note that the change signs the account out everywhere else, and `NewPasswordFields` (**New password** and **Confirm password**, at least 12 characters, errors shown as the user types). **Update password** stays disabled until both pass.
2. Submitting posts `{ token, new_password }` to `POST /auth/reset-password`.
3. **Success** shows **Password updated** with the server's message, a reminder that other devices were signed out, and **Sign in**.
4. **A used, expired, or unknown link** (`detail.code` `invalid_reset_token`), or a link without a token, shows **This reset link can't be used**. The notice explains that links work once and expire 60 minutes after approval. It offers **Request a new link** (`#/forgot-password`) and **Back to sign in**. Other errors, such as a rejected password, appear in an inline danger `Notice`; the form stays open.
