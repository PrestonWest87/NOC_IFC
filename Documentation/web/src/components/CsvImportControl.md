# CsvImportControl

**Source:** [`web/src/components/CsvImportControl.tsx`](../../../../web/src/components/CsvImportControl.tsx)

**Import CSV** opens a `.csv` file picker. The component rejects files over 1 MB, reads the file as text, and calls `onImport(csvText, mode)`.

By default, the user can choose:

- `merge`: update matching rows and add the rest;
- `replace`: replace all rows.

`mergeOnly` hides this selector for imports that never delete rows. Read failures and oversized files call `onError`.

If `template` is set (`{filename, headers, rows?}`), the component also shows **Template**. It downloads a blank CSV with the import headers and any required prefilled rows, such as risk-setting names or scheduler job keys. The caller posts the text. The component does not validate it; the server parses the file and reports row errors.

Administration uses this component for Email Contacts and Network Orders & Circuits, which support merge or replace. Resource Allocation uses merge-only imports for equipment and technicians. Internal Assets replaces each inventory. RSS Sources imports keywords and feeds. Application Settings imports risk scoring and scheduler timing.

Every use supplies a `template`. Pair the control with `downloadCsv` from [`utils/csv.ts`](../../../../web/src/utils/csv.ts) to provide the matching export.
