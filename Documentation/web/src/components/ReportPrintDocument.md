# `ReportPrintDocument`

**Source:** [`web/src/components/ReportPrintDocument.tsx`](../../../../web/src/components/ReportPrintDocument.tsx)

Creates a portal containing a branded report cover, department/title, Central-time prepared metadata, Markdown body, and optional footer. It reads [`branding`](../utils/branding.md), uses defaults while the query is unavailable, and strips emojis from the printed title/body. Print-only styles hide the app shell and keep report content paginated.

[`printReport.ts`](../../../../web/src/pages/reporting/printReport.ts) (covered by the [ReportingPage reference](../pages/ReportingPage.md)) switches the document into print mode and invokes `window.print()`; the browser provides **Save as PDF**. There is no server-side PDF renderer.
