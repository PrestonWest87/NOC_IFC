# Component: `web/src/components/MarkdownContent.tsx`

Renders Markdown used by generated briefs, reports, and detection packages. The shared parser also supplies HTML for the Regional Grid SitRep email, keeping its displayed brief and email output aligned.

## Supported subset

The parser supports paragraphs, ATX headings, ordered and unordered/nested lists, blockquotes, horizontal rules, fenced code, tables, bold and italic emphasis, inline code, and safe links. Raw HTML is rendered as text. Unsupported link schemes remain plain text.

## `MarkdownContent({ content })`

Parses content into blocks and inline nodes, then renders semantic React elements with theme-aware styles. Lists are styled with explicit `decimal`/`disc` markers because the global CSS reset removes them. It does not use `dangerouslySetInnerHTML` or render raw HTML.

## `MarkdownPreview({ content })`

Renders the same Markdown as one run of inline text for a clamped preview inside a clickable row (Shift Logbook entry list): bold, italics, and code are kept, blocks are joined with spaces, and links render as plain text because a nested link inside a clickable row is invalid.
