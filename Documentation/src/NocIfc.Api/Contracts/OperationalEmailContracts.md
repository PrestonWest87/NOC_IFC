# `NocIfc.Api/Contracts/OperationalEmailContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/OperationalEmailContracts.cs`](../../../../src/NocIfc.Api/Contracts/OperationalEmailContracts.cs)

## Operational Email catalog DTOs

`OperationalEmailTemplateResponse` returns template key/label/description, structured field descriptors, BCC/Cc/attachment capabilities, editable defaults, update time, `routing` (snake_case `OperationalEmailRouting`), and `circuit_scoped_bcc`. The aggregate response includes all templates, active sender address/provider/enabled state, application timezone/abbreviation, latest shift analysis/time, and attachment limits.

`OperationalEmailReferenceDataResponse` combines Fiber contacts, ONPAGE department contacts, and Network Order/Circuit rows (A/Z/company/associated IDs) for composer autofill and recipient routing. `OperationalEmailSignatureResponse` exposes signature content, active/default flags, and created/updated times for the authorized page; it contains no user credential data.

Date formatting here is contract-specific: template `updated_at` has no explicit `Z`; latest shift analysis time and signature times use UTC formatting. Application catalog commands own `include_onpage` behavior and list availability. See [Operational Email API](../../../reference/API.md).
