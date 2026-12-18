# ShiftLogbookPage.tsx

**Source:** [`web/src/pages/ShiftLogbookPage.tsx`](../../../../web/src/pages/ShiftLogbookPage.tsx) and [`web/src/pages/shift-logbook/`](../../../../web/src/pages/shift-logbook/)

Shift Logbook page at `#/shift-logbook` (page permission `Shift Logbook`).

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`, via `useTabParam`). Tab ids are the grant ids in `utils/permissions.ts`; administrators see every tab. With no granted tabs, an empty state asks the user to request access.

| Tab id | Label | Component | Grant |
|---|---|---|---|
| `active` | Active shift | `shift-logbook/ActiveShiftTab.tsx` | `Tab: Shift Log -> Active Shift` |
| `history` | History | `shift-logbook/HistoryTab.tsx` | `Tab: Shift Log -> History` |

## Data (`shift-logbook/logbook.ts`)

- `useLogEntries(role, from, to)`: `GET /logbook/entries?role_filter=&start_date=&end_date=` (inclusive Central dates, 30 s; the previous result stays visible while the next loads). The API returns entries that are not soft-deleted, newest first. `role_filter` applies to administrators only; the server pins other users to their own role, and to today without the History grant.
- `useLogRoles()`: `GET /logbook/roles` (5 min stale), for the administrator role pickers.
- Writes invalidate every `["logbook", …]` query.

## Active shift

- **Summary strip**: entries today, distinct analysts, and the last entry's time and author.
- **New entry** (`Action: Submit Shift Log`; otherwise an info notice): shift (Morning, Afternoon, Evening, or No shift with a date up to today), **Log as role** for administrators, and notes (20,000-character limit, enforced by the server; a counter appears near the limit). Ctrl/⌘+Enter or **Add to log** sends `POST /logbook/entries` with query parameters `role`, `shift_period`, `content`, and `custom_date` (No shift only). The shift defaults to the user's profile default shift.
- **Draft from AIOps** (`AIOps RCA` page and `Action: Run RCA Analysis`): `POST /rca/analyze`, then appends one line per correlated site with priority, origin node, time down (alert times are parsed as UTC with `ensureUtcDate`), and the likely root cause. With no clusters it appends "No active AIOps infrastructure incidents."
- **Today's log**: today's entries as a timeline (`EntryList`); each row's two-line preview renders inline Markdown with `MarkdownPreview` (bold, italics, code; links as plain text, since the row is a button). Selecting one opens `EntryDialog`, which renders the full Markdown.
- **Handoff report** (`Action: Generate Reports`): scope Shift, End of day, or Week. `POST /logbook/generate-summary` with `role_filter`, `shift_period`, `timeframe` (`shift`/`fullday`/`week`), `timeframe_label`, and `auto_append: true`, so the report is also added to the log. Administrators pick the roles for Shift and Week; End of day uses the caller's role. The result renders as Markdown; the five-minute LLM budget is paired with a six-minute Nginx route timeout. A source-only fallback (`used_fallback`) shows a warning notice with sanitized provider details when available. Errors show toasts.

## History

- Toolbar: text search (analyst, notes, shift, role), from/to dates (default the last 7 days) with Today / 7 / 30 / 90-day shortcuts, a role filter for administrators, refresh, and **Export CSV** for administrators.
- Entries are grouped under sticky Central-day headings.
- CSV columns: `Local_Time,Analyst,Role,Shift_Period,Content`, for the visible (searched) rows; free-text cells pass through `csvSafe`. File name `NOC_ShiftLogs_<ROLE>_<from>_to_<to>.csv`.

## Entry dialog (`shift-logbook/EntryList.tsx`)

Shows the author, time, shift, role, and the content as Markdown (single line breaks are kept). **Delete** asks for confirmation, then sends `PATCH /logbook/entries/{id}` with `{ "is_deleted": true }`. It is offered with `Action: Submit Shift Log` to the entry's author, to `Action: Manage Shift Logs`, and to administrators, matching the server check. Deleted entries leave the log and later handoff reports; the API does not return them, so there is no restore control.
