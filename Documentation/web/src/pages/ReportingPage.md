# ReportingPage.tsx

**Source:** [`web/src/pages/ReportingPage.tsx`](../../../../web/src/pages/ReportingPage.tsx) and [`web/src/pages/reporting/`](../../../../web/src/pages/reporting/)

Reporting & Briefings page at `#/reporting` (page permission `Reporting & Briefings`).

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`, via `useTabParam`). Tab ids are the grant ids in `utils/permissions.ts`; administrators see every tab. With no granted tabs, an empty state asks the user to request access.

| Tab id | Label | Component | Grant |
|---|---|---|---|
| `daily` | Daily Fusion | `reporting/DailyFusionTab.tsx` | `tab.reporting.daily-fusion` |
| `builder` | Report builder | `reporting/ReportBuilderTab.tsx` | `tab.reporting.builder` |
| `library` | Shared library | `reporting/LibraryTab.tsx` | `tab.reporting.library` |

`reports.generate` gates generation; `reports.dispatch` gates email; `reports.library.manage` gates saving to the library and library deletion. The server enforces the same grants.

## Shared (`reporting/shared.tsx`)

- `ReportBody`: report Markdown (`MarkdownContent`) in the dashboard brief reading style; report prose is emoji-stripped before rendering.
- `EmailForm`: recipients field and Send. Posts the given payload plus `recipients` and toasts the `{ status, message }` reply. Report bodies are cleaned before sending and by the server. The server validates the list (comma/semicolon-separated, at most 20 addresses, no line breaks); its 422 detail is shown as the error.

## Daily Fusion

- `GET /reporting/daily-briefings` (60 s), newest report date first. The **Archive** lists the dates; the newest is selected by default.
- `report_date` is a Central calendar date serialized as local midnight without an offset, so the page reads its date part directly (converting from UTC would show the previous day).
- **Generate yesterday's** (`reports.generate`): `POST /reporting/generate-daily`. The endpoint answers 200 with `status: "error"` when AI is disabled or generation fails; that shows an error toast. On success the archive refreshes and the newest report is selected. Regenerating a date replaces it.
- **Broadcast** (`reports.dispatch`): `POST /reporting/broadcast` with `report_date` (`YYYY-MM-DD`), `content`, and `recipients`. Older archived body text is cleaned on API read; persistence is not rewritten.

## Report builder

1. **Sources**: `POST /reporting/search-articles` with `target` (up to 500 characters; terms separated by spaces, commas, or semicolons, quoted phrases, OR-combined) and `days_back` (1, 3, 7, 14, or 30). The server returns up to 30 matches and validates the terms; its error message is shown. All matches start selected.
2. **Report brief**: analyst (defaults to the user's name, up to 120 characters) and objective (up to 4,000). **Generate** (`reports.generate`) sends `POST /reporting/generate-custom` with the selected `article_ids`, `target`, `days_back`, `objective`, and `analyst`.
3. **Progress**: polls `GET /reporting/generate-custom-status` every 2 s. The generation id (`custom_report_gen_id`) and the finished report (`custom_report_content`) are kept in `sessionStorage`, because the status endpoint returns a finished report only once; polling resumes and the report stays available after navigating away.
4. **Generated report**: the title editor strips emojis as text is entered; the generated body is cleaned before display and retained in `sessionStorage`. **Export PDF** renders the shared branded print document and opens the browser's native print dialog (choose **Save as PDF**). The `reporting/printReport.ts` helper sets print mode and invokes `window.print()`. **Save** (`reports.library.manage`) posts `POST /reporting/save-report` with the title (up to 200 characters), the user's name as author, and the content; **Email** (`reports.dispatch`) posts `POST /reporting/broadcast-custom` with the title and content. Both UI and server clean report text, including titles for new saves/broadcasts. Older saved library titles and bodies are cleaned when read, not rewritten. **New report** clears the stored report.

## Shared library

- `GET /reporting/saved-reports` (30 s) in a table (title, author, saved time) with a text search over title, author, and content.
- Selecting a title opens the report in a dialog. **Delete** (`reports.library.manage`) confirms, then sends `DELETE /reporting/saved-reports/{id}`.
