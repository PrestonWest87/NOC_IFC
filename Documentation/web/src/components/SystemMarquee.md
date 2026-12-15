# Component: `web/src/components/SystemMarquee.tsx`

**Source:** [`web/src/components/SystemMarquee.tsx`](../../../../web/src/components/SystemMarquee.tsx)

`SystemMarquee()` renders zero, one, or two full-width bands above the status bar. [`Layout`](Layout.md#status-bar) describes what users see; this page records where each band's data comes from.

| Band | Source | Rule |
|---|---|---|
| Restore (red, with progress) | [`useRestoreNotice`](../hooks/useRestoreNotice.md) | Shown while a restore is active; takes the backup band's place. Progress bar width is the reported percent (clamped 2–100), or indeterminate when none is reported. |
| Backup (amber) | `backup` from [`useSystemStatus`](../hooks/useSystemStatus.md) | Shown while any process writes a full backup and no restore is active. Labels `manual`, `scheduled`, and `pre-restore` kinds. |
| Severe weather (orange) | `GET /regional/weather-alerts-log`, every 30 s (shares the Weather Alerts Log query cache) | Only for users with the Regional Grid page and `Tab: Regional Grid -> Weather Alerts Log`. Keeps current NWS alerts (`isCurrentNws`) whose severity is Extreme or Severe, or whose event names Extreme Wind; leaves out USGS earthquakes and flood events (by request). |

Each band's scrolling text is `aria-hidden`; a `role="status"` screen-reader line carries its first two messages.
