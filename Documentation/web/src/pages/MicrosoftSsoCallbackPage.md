# `MicrosoftSsoCallbackPage`

**Source:** [`web/src/pages/MicrosoftSsoCallbackPage.tsx`](../../../../web/src/pages/MicrosoftSsoCallbackPage.tsx)

Completes the browser side of Microsoft sign-in at `#/sso/callback`. The page reads the one-time handoff code and flow state from the hash-route query, then removes the query from the visible route. It does not store the code in browser storage.

For an already-linked identity, the page posts the code to `/auth/microsoft/exchange`. For a new identity, it asks the user to confirm an existing NOC username and password, then posts them with the code to `/auth/microsoft/link`. On success, it accepts the returned session and navigates to a page available to that user. It shows a generic sign-in error when the callback failed or the handoff is missing; API errors are displayed through the shared error-message helper.

The exchange promise is held in a component ref so an effect rerun does not submit the same code twice while the page remains mounted. The API's short expiry, browser-binding cookie, one-time use, and link-attempt rules are documented in [Microsoft Entra sign-in](../../../reference/API.md#microsoft-entra-sign-in).
