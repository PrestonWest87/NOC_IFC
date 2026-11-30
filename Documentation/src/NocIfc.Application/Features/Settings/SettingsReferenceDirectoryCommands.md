# `SettingsReferenceDirectoryCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/SettingsReferenceDirectoryCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/SettingsReferenceDirectoryCommands.cs)

## Purpose

Validates and imports Fiber contacts, ONPAGE contacts, and Network Order/Circuit reference rows.

## Data flow and validation

- Direct replacements normalize required fields and cap each directory at 250 rows. Emails are single addresses; phone uses `SiteContactRules`.
- CSV parsing caps text at 1,000,000 characters, maps only documented header aliases, rejects unknown/duplicate/missing headers and over-wide rows, skips empty rows, and reports row-specific errors.
- `merge` updates rows by case-insensitive email/department/circuit ID; `replace` replaces the full ordered directory. Fiber merge preserves phone if that column was omitted; network merge preserves association groups if their column was omitted.
- Associated circuit IDs are deduplicated, must resolve to one row, cannot self-link, and are made reciprocal. Imported association updates clear stale reciprocal links for explicitly updated IDs.
- Persistence receives actor IDs for audit attribution; audit details do not contain contact values.
