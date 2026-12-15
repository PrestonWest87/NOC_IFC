# `CsvRecordParser`

**Source:** [`src/NocIfc.Application/Features/Settings/CsvRecordParser.cs`](../../../../../src/NocIfc.Application/Features/Settings/CsvRecordParser.cs)

## Purpose

Small RFC-style CSV record parser shared by asset, settings-directory, RSS keyword/feed, and Resource Allocation imports.

## Parsing rules

It handles quoted fields, doubled quote escapes, commas/newlines inside quoted fields, CRLF and LF record endings, and trailing empty fields. Unterminated quoted input raises `ArgumentException`. A leading byte-order mark (added by the app's own exports and Excel's "CSV UTF-8") is removed first; left in, it made a quoted first header cell parse as literal text, so asset imports rejected exported files.

## Header-mapped tables

`ReadTable` turns CSV text (≤ 1,000,000 characters) into normalized records for settings-directory, RSS, and Resource Allocation imports. Headers are lower-cased, non-alphanumerics fold to `_`, and each maps through the caller's alias table. Unknown, duplicate, or missing required columns are refused. Blank rows are skipped, and a row with more values than the header is refused. The caller's normalizer validates each row; its `ArgumentException` is rethrown prefixed with `CSV row N:` (the 1-based line of the record). The caller sets the row limit. Returns the records and the fields whose columns were present.
