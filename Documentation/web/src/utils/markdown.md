# `web/src/utils/markdown.ts`

**Source:** [`web/src/utils/markdown.ts`](../../../../web/src/utils/markdown.ts)

## Supported representation

Defines discriminated node types for safe inline text/strong/emphasis/code/links/line breaks and block paragraphs/headings/code/quotes/lists/tables/rules. `parseInlineMarkdown` and `parseMarkdown` convert limited Markdown into typed nodes; they do not pass through raw HTML. Recursive inline/block/list nesting is bounded at depth 8.

`safeMarkdownHref` allows relative, HTTP(S), and `mailto:` links; it rejects empty/protocol-relative values, control/whitespace characters (any code point ≤ U+0020), and other explicit schemes. `parseInlineMarkdown` handles escapes, code spans, links, bold, emphasis, and line wrapping. Block parsing handles fenced code, headings, quotes, basic tables, nested lists, and paragraphs. Unsupported markup remains escaped text.

`markdownPlainText(content)` flattens parsed Markdown to one line of plain text (markers removed, blocks and table cells joined with spaces) for clamped previews such as article BLUF lines on the Operational dashboard and the RSS tab.

[`MarkdownContent`](../components/MarkdownContent.md) renders the parsed nodes as React elements, so extending syntax must preserve escaped text and URL checks. Email HTML is rendered on the server by `ReportingBroadcastCommands.RenderMarkdown`; see [reporting data flow](../../../architecture/DATA_FLOWS.md).
