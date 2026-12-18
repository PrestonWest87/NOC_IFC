# AccountSettingsPage.tsx

**Source:** [`web/src/pages/AccountSettingsPage.tsx`](../../../../web/src/pages/AccountSettingsPage.tsx)

Personal account settings at `#/account`, opened from the user card at the bottom of the sidebar. Open to every signed-in user: it is not tied to a page permission, and its endpoints require only authentication. Built with `PageShell` and `SectionLayout`; the sections come from `ACCOUNT_SECTIONS` in [`pageTabs`](../utils/pageTabs.md) (so the quick-open palette lists them too), and the active section is kept in the URL (`?tab=`).

| Section | Shown to | Behavior |
|---|---|---|
| `profile` | Everyone | Display name, job title, contact info, default shift (`No Shift`, `Morning`, `Afternoon`); read-only username and roles; account type; last sign-in and last activity in Central Time. **Save changes** is enabled only when a field differs from the saved profile and posts `POST /auth/update-profile` with empty password fields. |
| `password` | Everyone | Current, new, and confirm fields with a show/hide toggle. Requires at least 12 characters and a matching confirmation before submitting. `POST /auth/update-profile` overwrites all profile fields on every call, so the request resends the **saved** profile values (not unsaved edits from the Profile section) with `old_password`/`new_password`. |
| `recovery` | Individual accounts | Status badge (verified, awaiting approval, awaiting verification, not verified, missing). `POST /auth/request-recovery-email` submits a change for user-administrator approval; while approval is pending, administrators see the single-admin `DEFAULT_ADMIN_EMAIL` guidance; after approval, `POST /auth/resend-recovery-email-verification` resends the link. |
| `appearance` | Everyone | Theme picker (radio group) with a live preview of each theme's colors; selecting calls `selectTheme`, which applies the theme and saves it to the account. For signed-in users, a **Clock format** control (12-hour / 24-hour) saves the status-bar clock's starting format with `POST /auth/update-clock-format` `{clock_24h}`; selecting the clock itself still switches the format for the current session only. |

Save, password, request, and resend results appear as toasts (no browser alerts). Pending approval/verification status stays inline in the Recovery email section as a `Notice`. The recovery-email reminder toast from `Layout` links to `#/account?tab=recovery`.
