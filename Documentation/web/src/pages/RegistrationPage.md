# Page: `RegistrationPage`

**Source:** `web/src/pages/RegistrationPage.tsx`

**Route:** `/register?token=<invitation token>` (public). Renders inside [`AuthLayout`](../components/AuthLayout.md), the same frame as sign-in. Sets `document.title` to "IFC · Set up your account".

## Flow

1. Validates the token with `GET /auth/register/validate` (React Query, no retry), showing skeletons meanwhile.
2. A missing, invalid, expired, or used token shows **This invitation can't be used** (`role="alert"`) with the server's message, a note to ask the inviting administrator for a new link, and **Go to sign in**.
3. A valid invitation shows "Set up your account", the invited **Username**, **Role**, and **Email**, and when the invitation expires (Central time).
4. The form collects:
   - **Password** and **Confirm password** (required, at least 12 characters). Length and mismatch errors show under the fields as the user types, and **Create account** stays disabled until both pass. A hidden `username` field lets password managers save the credentials.
   - **Full name** (required), **Job title**, and **Contact information**.
   - **Default shift** (No Shift, Morning, Afternoon, or Evening), preselected later in the Shift Logbook.
   - **Theme**, which applies to the page immediately as a preview (saved locally; `selectTheme(id, false)`) and is sent with the registration.
5. **Create account** posts `POST /auth/register` with `token`, `password`, `full_name`, `job_title`, `contact_info`, `default_shift`, and `theme`. Errors show as an inline danger `Notice`. On success it stores `noc_token` and `noc_user` in `sessionStorage`, navigates to `homePath(user)` (the first granted page), and reloads so the auth provider picks up the session.

Theme and default shift are profile choices, not authorization controls.
