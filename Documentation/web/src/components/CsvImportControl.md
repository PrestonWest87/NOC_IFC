# CsvImportControl

**Source:** [`web/src/components/CsvImportControl.tsx`](../../../../web/src/components/CsvImportControl.tsx)

An **Import CSV** button that opens a file picker (`.csv`), refuses files over 1 MB, reads the file as text, and passes it to `onImport(csvText, mode)`. By default a select offers `merge` (update matches, add the rest) or `replace` (replace all rows); `mergeOnly` hides it for imports that never delete. Read failures and oversized files go to `onError`. The caller posts the text and validates nothing itself: the server parses and reports row errors.

Used by Administration → Email Contacts and Network Orders & Circuits (merge or replace) and by Facilities & sites → Resource Allocation data for equipment and techs (merge only). Pair it with `downloadCsv` from [`utils/csv.ts`](../../../../web/src/utils/csv.ts) for the matching export.
