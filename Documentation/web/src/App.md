# Module: `web/src/App.tsx`

Application root for the React SPA. It provides React Query, hash routing, authentication, theme synchronization, error boundaries with status pages, the realtime AIOps bridge, and `BrandingFavicon`, which applies the public branding favicon to browser-tab icon links and restores static defaults when it is cleared.

## `ProtectedLayout()`

This is the layout route for every protected page. Without a user, it redirects to `/login`.

For signed-in users, it renders `Layout` once. An `ErrorBoundary` shows `PageErrorPage` and is keyed by path, so an error clears on navigation. `Suspense` shows `PageLoading`, a thin indeterminate bar, while the `Outlet` loads. The outlet uses `animate-page-in` so each page fades up on entry.

The shell stays mounted while a lazy page loads or fails.

## `PageGuard({ page, children })`

Renders the page when `hasPagePermission(user, page)` passes; otherwise shows `AccessDeniedPage` inside the shell. The session is kept.

## `AppRoutes()`

Public routes: `/login`, `/register`, `/forgot-password`, `/reset-password` (single-use token), `/verify-email` (approved verification token), and `/sso/callback` (Microsoft SSO handoff/link confirmation). The callback route is outside `SignedOutOnly` so it can replace any stale local session. `/account` renders Account settings for every signed-in user (inside the shell, no page guard). The former `/settings` route redirects to `/admin` when `canOpenAdmin(user)` and otherwise to `/account`. Protected routes are generated from `PAGE_ROUTES` in `web/src/utils/routeConfig.ts` (see that module for the path/permission table); each page is a `React.lazy` component created once at module load and wrapped in `PageGuard`. Any other path inside the protected layout renders `NotFoundPage` (a signed-out user is sent to `/login` first).

## `ErrorBoundary({ fallback })`

Class error boundary: `getDerivedStateFromError` stores the error, `componentDidCatch` logs it, and `fallback(error)` renders in place of the children. Around each protected page it renders `PageErrorPage` inside the shell; around `AppRoutes` it renders the full-screen `AppCrashScreen`. See [StatusPages](pages/StatusPages.md).

## `RealtimeBridge()`

Calls `useAIOpsWebSocket()` once inside the authenticated provider tree and renders no visible markup. The hook publishes dashboard state and command behavior to the Zustand store and React Query cache.

## `RestoreMaintenanceNoticeHost()`

Reads the active restore from `useRestoreNotice` (`hooks/useRestoreNotice.ts`). That hook checks `GET /restore-status/active` on load, on window focus, and when an API call returns `restore_in_progress` (`noc:restore-in-progress`), and polls every 1.5 s only while a restore is active. It keeps the last active status in `localStorage` (`noc_restore_notice`) so the warning survives brief API downtime. On public routes (login, registration, password reset, recovery-email verification, and Microsoft SSO callback) a running restore shows a persistent, non-dismissible warning toast (key `restore-maintenance`) with the server's phase message and percent, removed when the restore ends. Pages inside the app layout show the restore in the system marquee instead (see [Layout](components/Layout.md)). Renders nothing itself.

## `queryClient`

Global `QueryClient` defaults:

- Query stale time: 30 seconds.
- No refetch on window focus.
- Refetch on reconnect.
- One retry.

## Default `App()` Export

Provider hierarchy, from outermost to innermost:

1. `QueryClientProvider`, with `Toaster` beside the router so toasts also cover the login and recovery pages.
2. `HashRouter`.
3. `AuthProvider`.
4. `ThemeSync` (from `components/ThemeSync.tsx`) and `RestoreMaintenanceNoticeHost` (inside the router, because it reads the route).
5. `RealtimeBridge`.
6. `ErrorBoundary` with the full-screen `AppCrashScreen` around `AppRoutes`.

`HashRouter` allows the nginx static server to serve all client routes without server-side route rewriting.
