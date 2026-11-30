# `NocIfc.Api/Contracts/AssetInventoryContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/AssetInventoryContracts.cs`](../../../../src/NocIfc.Api/Contracts/AssetInventoryContracts.cs)

## CSV import body

`AssetCsvImportRequest` accepts one JSON property, `csv_body`, containing CSV text. Unknown JSON members are rejected. Parsing, header mapping, numeric bounds, row validation, and all-or-nothing replacement are handled by `AssetInventoryCommands`; the controller is administrator-only. This DTO intentionally does not embed file upload/binary handling.
