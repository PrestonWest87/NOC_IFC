# Hook: `web/src/hooks/useRestoreNotice.ts`

**Source:** [`web/src/hooks/useRestoreNotice.ts`](../../../../web/src/hooks/useRestoreNotice.ts)

`useRestoreNotice()` returns the active database restore (`{ active, state?, message?, percent? }`) or `null`. It is used by `RestoreMaintenanceNoticeHost` in [`App`](../App.md) and the restore band in [`SystemMarquee`](../components/SystemMarquee.md).

- Reads `GET /restore-status/active`, which is public and exempt from the restore gate, so it answers while other API calls return 503.
- Checks on load and on window focus, and when the API client dispatches `noc:restore-in-progress` (any response with `restore_in_progress`). It polls every 1.5 s only while a restore is active, including in background tabs.
- Keeps the last active notice in `localStorage` (`noc_restore_notice`) and removes it once the server reports no restore, so a reload during brief API downtime still shows the notice. React Query also keeps the last good response while the API is unreachable.
