# `web/src/utils/markdown.ts`

**Source:** [`web/src/utils/markdown.ts`](../../../../web/src/utils/markdown.ts)

## Supported representation

Defines discriminated node types for safe inline text/strong/emphasis/code/links/line breaks and block paragraphs/headings/code/quotes/lists/tables/rules. `parseInlineMarkdown` and `parseMarkdown` convert limited Markdown into typed nodes; they do not pass through raw HTML. Recursive inline/block/list nesting is bounded at depth 8.

`safeMarkdownHref` allows relative, HTTP(S), and `mailto:` links; it rejects empty/protocol-relative values, control/whitespace characters, and other explicit schemes. `parseInlineMarkdown` handles escapes, code spans, links, bold, emphasis, and line wrapping. Block parsing handles fenced code, headings, quotes, basic tables, nested lists, and paragraphs. Unsupported markup remains escaped text.

`markdownToHtml` renders the parsed nodes into inline-styled email-friendly HTML. Text and attributes are HTML-escaped; links use the sanitized href. This same utility is shared by React content and email/report rendering, so extending syntax must preserve escaped text and URL checks. See [`MarkdownContent`](../components/MarkdownContent.md) and [reporting data flow](../../../DATA_FLOWS.md).
