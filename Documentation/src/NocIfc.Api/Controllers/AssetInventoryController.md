# `NocIfc.Api/Controllers/AssetInventoryController.cs`

**Source:** [`src/NocIfc.Api/Controllers/AssetInventoryController.cs`](../../../../src/NocIfc.Api/Controllers/AssetInventoryController.cs)

## Endpoints

Route base `/api/v1/admin/assets`. Reads (CSV export) require `page.admin` and `tab.admin.assets`; imports require `settings.assets.manage`.

- `GET /software` returns `[{name}]`; `GET /hardware` returns each asset's importable columns, for CSV export.
- `POST /software` accepts CSV text and replaces the software asset inventory.
- `POST /hardware` accepts CSV text and replaces the hardware asset inventory.

`AssetInventoryCommands` parses/validates row fields and delegates atomic replacement to `IAssetInventoryStore`. A successful import returns `{status:"ok", message}`; a rejected file returns 422 `{detail}` (it used to return 200 with `status:"error"`, which the page showed as a success). Authorization is enforced before entering the action.
