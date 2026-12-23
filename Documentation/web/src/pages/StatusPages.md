# StatusPages.tsx

**Source:** [`web/src/pages/StatusPages.tsx`](../../../../web/src/pages/StatusPages.tsx)

Housekeeping pages for missing routes, missing permissions, and failures. All share `StatusView`: a toned icon, a monospace status line (for example `404 · Not found`), a heading, an explanation, actions, and optionally **Technical details**, a collapsed block with plain-text diagnostics and **Copy for support**.

| Export | Shown when | Where | Actions |
|---|---|---|---|
| `NotFoundPage` | A signed-in user opens a `#/` path with no route (`<Route path="*">`). Shows the requested path. | Inside the shell | Go to the user's start page; Go back (only when the tab has earlier history) |
| `AccessDeniedPage({ page })` | `PageGuard` finds no grant for the page. Names the page and says the session is still active. Wrapped in `role="alert"`. | Inside the shell | Go to start page; Go back |
| `PageErrorPage({ error })` | A page throws while rendering, or its lazy code fails to load (the in-shell `ErrorBoundary`, reset on navigation). | Inside the shell | Reload page; Go to start page |
| `AppCrashScreen({ error })` | Anything outside the shell throws (the boundary around `AppRoutes`: sign-in, recovery pages, or the shell itself). Uses no auth or router state. | Full screen, on a card with the brand | Reload; Go to sign in |

- **Start page** is `homePath(user)` from `utils/routeConfig.ts` (the first granted page that passes its visibility rule, or `/account` when none is available); the button names it, for example **Go to Global Dashboards**.
- **Update available:** when the error is a failed dynamic import (`isStaleChunk`), which happens when a deploy replaces the hashed page bundles while a tab is open, `PageErrorPage` and `AppCrashScreen` instead say a newer version is available and offer only **Reload**, without technical details.
- **Technical details** list the error message, the current hash path, the Central time, and the browser user agent. Nothing is sent anywhere; the operator copies it for an administrator. The render error and component stack are also logged to the console by `ErrorBoundary`.
- Each in-shell page sets the browser tab title through `PageShell` (`IFC · Page not found`, `IFC · <page>` for access denied, `IFC · Something went wrong`, or `IFC · Update available`).
