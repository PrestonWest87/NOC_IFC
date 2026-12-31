# `NocIfc.Api/Contracts/SettingsReferenceDirectoryContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/SettingsReferenceDirectoryContracts.cs`](../../../../src/NocIfc.Api/Contracts/SettingsReferenceDirectoryContracts.cs)

## Directory request/response types

Fiber contact, ONPAGE contact, network-order record, and all corresponding collection update requests reject unmapped JSON properties. Collection conversions reject null collections/null row objects and map to application inputs; field content/count/phone/email/company/association checks are performed by `SettingsReferenceDirectoryCommands`.

`SettingsDirectoryCsvImportRequest` accepts `csv_text` and mode (default `merge`); the command normalizes/validates the supported `merge`/`replace` policy. Response types include ordered rows, association IDs, and import counts (`imported_rows`, added, updated, total). They do not expose an audit detail with row values; storage audit records count only.

The request shapes are shared by Fiber/ONPAGE/network-order replace and CSV import endpoints. Use the same `Response.From` mappers for post-save results to preserve display order and exact snake_case. See [Settings reference-directory API](../../../reference/API.md).
