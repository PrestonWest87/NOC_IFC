# `CsvRecordParser`

**Source:** [`src/NocIfc.Application/Features/Settings/CsvRecordParser.cs`](../../../../../src/NocIfc.Application/Features/Settings/CsvRecordParser.cs)

## Purpose

Small RFC-style CSV record parser shared by asset and settings-directory imports.

## Parsing rules

It handles quoted fields, doubled quote escapes, commas/newlines inside quoted fields, CRLF and LF record endings, and trailing empty fields. Unterminated quoted input raises `ArgumentException`; semantic headers, row limits, and field validation are handled by each import command.
