# `HelixChangeCalendarCsv`

**Source:** [`src/NocIfc.Application/Features/Reporting/HelixChangeCalendarCsv.cs`](../../../../../src/NocIfc.Application/Features/Reporting/HelixChangeCalendarCsv.cs)

## Purpose

Parses the Helix change calendar CSV export into [`ChangeRequest`](../../../NocIfc.Domain/Reporting/ChangeRequest.md) records. Rows are split by the shared `CsvRecordParser.Read` (quoted fields, embedded commas and line breaks, byte-order mark).

## Contract

- The header row must name `Display ID`, `Summary`, `Status`, and `Risk Level` (any order, case-insensitive). `Start date` and `End date` are read when present. Other columns (the real export also has `Priority`, `Ticket Type`, and a trailing empty header) are ignored; `CsvRecordParser.ReadTable` is not used because it rejects unknown columns.
- Rows whose four cells are blank are skipped. Each other row is validated:
  - Display ID: `CRQ` and 12 digits, upper-cased.
  - Summary: required, at most 1,000 characters.
  - Status: required, at most 100 characters.
  - Risk Level: `Risk Level 1` through `Risk Level 5`, case-insensitive.
  - Start date / End date: optional. Helix writes `Dec 21, 2026, 12:00 PM`; `Dec 21, 2026 12:00 PM`, `12/21/2026 12:00 PM`, and `12/21/2026 12:00` (a file re-saved in Excel) are also accepted. `Parse(text, exportZone)` reads them as wall times in `exportZone` and converts to UTC; a time skipped by daylight saving, or an end before the start, is rejected.
- A Display ID listed more than once (a calendar can repeat a change on each day) keeps its first row.
- More than `MaxRows` (5,000) changes, or any invalid row, throws `ArgumentException` naming the row (header is row 1). `MaxFileBytes` (2 MB) is enforced by the controller.
- `RiskBand(level)`: 1–2 `Low`, 3 `Medium`, 4–5 `High`. The web's `CHANGE_RISK_BANDS` must match.
