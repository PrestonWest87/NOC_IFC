# Module: `web/src/utils/csv.ts`

Creates browser CSV downloads for Settings reference directories, IOC hunt targets, and shift-log exports, and parses CSV text chosen in the browser for imports that the page validates itself.

## Exports

| Symbol | Input | Behavior |
|---|---|---|
| `buildCsv(headers, rows)` | Column names and ordered rows of values | Returns UTF-8-friendly CSV text with a BOM, CRLF row separators, and every cell quoted with embedded quotes escaped. |
| `downloadCsv(filename, headers, rows)` | Download name, headers, and ordered rows | Builds a CSV Blob, creates a temporary object URL, and starts a browser download. |
| `csvSafe(value)` | One cell's text | Prefixes `'` to text starting with `=`, `+`, `-`, `@`, tab, or CR so a spreadsheet does not run it as a formula. Use it for cells holding free text from users or external sources. |
| `parseCsvRecords(text)` | CSV text | Parses quoted fields, doubled quotes, CR/LF, and a leading BOM into records keyed by lower-cased, trimmed header. Blank rows are skipped; values are trimmed, and the `'` that `csvSafe` adds before `=`, `+`, `-`, or `@` is removed so exports re-import unchanged. Throws on an unclosed quote, a missing header, or a row wider than the header (with its row number). Used by the Facilities and Application Settings CSV imports. |

Email-contact exports use the same headers accepted by their importers. Network-order exports write `associated_circuit_network_order_ids` as semicolon-separated circuit IDs so reciprocal associations can be restored through the existing CSV import.
