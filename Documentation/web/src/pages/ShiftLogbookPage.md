# ShiftLogbookPage.tsx

**Source:** [`web/src/pages/ShiftLogbookPage.tsx`](../../../../web/src/pages/ShiftLogbookPage.tsx) and [`web/src/pages/shift-logbook/`](../../../../web/src/pages/shift-logbook/)

Shift Logbook page at `#/shift-logbook` (page permission `Shift Logbook`).

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`, via `useTabParam`). Tab ids are the grant ids in `utils/permissions.ts`; administrators see every tab. With no granted tabs, an empty state asks the user to request access.

| Tab id | Label | Component | Grant |
|---|---|---|---|
| `active` | Active shift | `shift-logbook/ActiveShiftTab.tsx` | `tab.shift-logbook.active` |
| `history` | History | `shift-logbook/HistoryTab.tsx` | `tab.shift-logbook.history` |

## Data (`shift-logbook/logbook.ts`)

- `useLogEntries(role, from, to)`: `GET /logbook/entries?role_filter=&start_date=&end_date=` (inclusive Central dates, 30 s; the previous result stays visible while the next loads). The API returns entries that are not soft-deleted, newest first. `role_filter` applies to administrators only; the server pins other users to their own role, and to today without the History grant.
- `useLogRoles()`: `GET /logbook/roles` (5 min stale), for the role pickers shown with `logbook.roles.all`.
- Writes invalidate every `["logbook", …]` query.

## Active shift

- **Summary strip**: entries today, distinct analysts, and the last entry's time and author.
- **New entry** requires `logbook.entries.submit`; otherwise the page shows an information notice.
  - Choose Morning, Afternoon, Evening, or No shift. No shift allows a date up to today.
  - Users with `logbook.roles.all` can choose any **Log as role** value. Users with several roles can choose one of their own roles.
  - Notes are limited to 20,000 characters by the server. A counter appears near the limit.
  - Ctrl/⌘+Enter or **Add to log** sends `POST /logbook/entries` with `role`, `shift_period`, `content`, and `custom_date` (No shift only). The shift defaults to the user's profile default.
- **Draft from AIOps** requires `page.aiops-rca`, `aiops.rca.run`, and the Active Board or Predictive Analytics tab.
  - The page calls `POST /rca/analyze`, then adds one line per correlated site with priority, origin node, time down, and likely root cause. Alert times are parsed as UTC with `ensureUtcDate`.
  - If there are no clusters, it adds "No active AIOps infrastructure incidents."
- **Today's log**: today's entries as a timeline (`EntryList`); selecting one opens `EntryDialog`.
- **Today's log**: today's entries as a timeline (`EntryList`); each row's two-line preview renders inline Markdown with `MarkdownPreview` (bold, italics, code; links as plain text, since the row is a button). Selecting one opens `EntryDialog`, which renders the full Markdown.
- **Handoff report** (`reports.generate`): scope Shift, End of day, or Week. `POST /logbook/generate-summary` with `role_filter`, `shift_period`, `timeframe` (`shift`/`fullday`/`week`), `timeframe_label`, and `auto_append: true`, so the report is also added to the log. Users with `logbook.roles.all` can select roles for Shift and Week; End of day uses the caller's role. The result renders as Markdown; a source-only fallback (`used_fallback`) shows a warning notice with the server's message. The LLM pipeline has a five-minute total budget and the dedicated Nginx route permits six minutes. Provider failure details are included with the fallback message; other errors show toasts.

## History

- Toolbar: text search (analyst, notes, shift, role), from/to dates (default the last 7 days) with Today / 7 / 30 / 90-day shortcuts, a role filter with `logbook.roles.all`, refresh, and **Export CSV** of the visible entries for everyone.
- Entries are grouped under sticky Central-day headings.
- CSV columns: `Local_Time,Analyst,Role,Shift_Period,Content`, for the visible (searched) rows; free-text cells pass through `csvSafe`. File name `NOC_ShiftLogs_<ROLE>_<from>_to_<to>.csv`.

## Entry dialog (`shift-logbook/EntryList.tsx`)

Shows the author, time, shift, role, and the content as Markdown (single line breaks are kept). **Delete** asks for confirmation, then sends `PATCH /logbook/entries/{id}` with `{ "is_deleted": true }`. It is offered with `logbook.entries.submit` to the entry's author, to `logbook.entries.manage`, and to administrators, matching the server check. Deleted entries leave the log and later handoff reports; the API does not return them, so there is no restore control.
