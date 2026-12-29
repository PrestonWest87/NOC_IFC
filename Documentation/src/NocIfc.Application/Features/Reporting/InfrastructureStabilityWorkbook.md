# `InfrastructureStabilityWorkbook`

**Source:** [`src/NocIfc.Application/Features/Reporting/InfrastructureStabilityWorkbook.cs`](../../../../../src/NocIfc.Application/Features/Reporting/InfrastructureStabilityWorkbook.cs)

## Purpose

Parses the SolarWinds "Stability over last 24 Hours" Excel export into [`InfrastructureStabilitySample`](../../../NocIfc.Domain/Reporting/InfrastructureStabilitySample.md) rows, reading the `.xlsx` zip/XML parts directly (`System.IO.Compression`, `System.Xml.Linq`) instead of adding a spreadsheet package.

## Contract

- Every `xl/worksheets/*.xml` part is one table. Its first non-empty cell is the title; `Metrics` maps title keywords to ids (`SWF` → `swf`, `G&T` → `gt`, `Data Center` → `datacenter`, `Backbone` → `backbone`). An unrecognized title rejects the file. Blank worksheets are skipped.
- The header row is the first row with `Timestamp` and `Availability` cells (any position, case-insensitive). It must also have a device column: `Caption` (G&T, Data Center; the node) or `Full Name` (SWF, Network Backbone), which `SplitFullName` splits at the first " - " and the first " · " into node, interface, and description (missing parts are empty). A blank device name or a part over 255 characters (`MaxNameLength`) rejects the row. `Average Response Time` (ms, 0 or more), `% Packet Loss`, and `Percent Down` (0–100) are read when the table has them; a blank cell is null. Other columns are ignored. Rows with blank Timestamp and Availability are skipped.
- Timestamps: `M/d/yyyy h:mm tt` (plus seconds and 24-hour variants) or an Excel serial date, read as wall time in the given zone and converted to UTC. A time skipped by the spring-forward change is rejected; a repeated fall-back hour converts as standard time.
- Percentages: a number with an optional `%`, 0–100. Response time: a number with an optional `ms`.
- Cells may be shared strings, inline strings, or plain values; references (`B12`) place sparse cells.
- Bounds: 20 MB file (`MaxFileBytes`, enforced by the controller), 64 MB per decompressed part (stops zip bombs; each sheet is loaded whole), 100,000 rows per sheet. DTDs are prohibited.
- Every failure is an `ArgumentException` whose message names the table and row, for the 422 response.
