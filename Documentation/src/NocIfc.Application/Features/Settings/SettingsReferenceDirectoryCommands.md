# `SettingsReferenceDirectoryCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/SettingsReferenceDirectoryCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/SettingsReferenceDirectoryCommands.cs)

## Purpose

Validates and imports Fiber contacts, ONPAGE contacts, and Network Order/Circuit reference rows.

## Data flow and validation

- Direct replacements normalize required fields and cap each directory at 250 rows. Emails are single addresses; phone uses `SiteContactRules`. A validation failure is prefixed with its 1-based row (`Row 3: …`), which the Settings editor uses to mark the field inline.
- CSV parsing is delegated to [`CsvRecordParser.ReadTable`](CsvRecordParser.md) with this directory's alias table and the 250-row cap: text ≤ 1,000,000 characters, only documented header aliases, unknown/duplicate/missing headers and over-wide rows rejected, empty rows skipped, row-specific errors.
- `merge` updates rows by case-insensitive email/department/circuit ID; `replace` replaces the full ordered directory. Fiber merge preserves phone if that column was omitted; network merge preserves association groups if their column was omitted.
- Associated circuit IDs are deduplicated, must resolve to one row, cannot self-link, and are made reciprocal. Imported association updates clear stale reciprocal links for explicitly updated IDs.
- Persistence receives actor IDs for audit attribution; audit details do not contain contact values.
