# Modules: `web/src/utils/AuthContext.ts` and `web/src/utils/AuthProvider.tsx`

`AuthContext.ts` holds the context object, `User`/`AuthContextType`, `useAuth`, and `signalAuthUserRefresh`; `AuthProvider.tsx` holds the provider component (kept apart so Fast Refresh can reload it). Together they implement the React authentication context for database-backed session tokens, user permissions, login persistence, profile refresh, and logout.

## `User`

Optional identity fields include `id`, `full_name`, `job_title`, `contact_info`, `default_shift`, `theme`, `clock_24h` (24-hour clock preference), and assigned `roles`. Access fields are `permissions` (effective permission IDs) and `allowed_site_types`. `favorites` holds the user's saved views (`{to, path, tab}`).

## `AuthContextType`

```ts
{
  user: User | null;
  token: string;
  acceptSession(user: User, token: string): void;
  login(username: string, password: string): Promise<User>;
  logout(): void;
  refreshUser(): Promise<void>;
}
```

## `AuthProvider({ children })`

Initializes `user` from `sessionStorage.noc_user` and `token` from `sessionStorage.noc_token`. On mount it registers a `noc:unauthorized` listener and calls `refreshUser()`.

### `login(username, password)`

Posts credentials to `/auth/login`. On success it passes the returned user/token to `acceptSession` and returns the user object.

### `acceptSession(user, token)`

Clears role-shadow state, stores a server-issued token/user under `noc_token` and `noc_user`, and updates React state. The Microsoft SSO callback uses the same operation after the API exchanges its single-use handoff code.

### `refreshUser()`

If a stored token exists, calls `/auth/me` through the API client. Successful data replaces the stored user and state. A `401` clears both session keys and resets state; transient network/API errors log a warning and retain the session.

### `logout()`

Fire-and-forgets `POST /auth/logout`, catches any request failure, immediately removes both session keys, and clears user/token state. It does not require the logout request to succeed before updating the UI.

## `useAuth()`

Returns the context value and must be called beneath `AuthProvider`. The API client separately handles a `401` by dispatching `noc:unauthorized`; the provider listener then clears in-memory auth state.
