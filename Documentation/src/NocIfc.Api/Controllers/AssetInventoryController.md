# `NocIfc.Api/Controllers/AssetInventoryController.cs`

**Source:** [`src/NocIfc.Api/Controllers/AssetInventoryController.cs`](../../../../src/NocIfc.Api/Controllers/AssetInventoryController.cs)

## Endpoints

Route base `/api/v1/admin/assets`; the entire controller requires the built-in administrator role.

- `POST /software` accepts CSV text and replaces the software asset inventory.
- `POST /hardware` accepts CSV text and replaces the hardware asset inventory.

`AssetInventoryCommands` parses/validates row fields and delegates atomic replacement to `IAssetInventoryStore`. Response shape preserves legacy `{status,message}` where parse/import failure is represented in the returned result; authorization is enforced before entering the action. This compatibility/admin surface is separate from application-setting edits and does not expose asset rows through these actions.
