# `NocIfc.Api/Contracts/CisaKevResponse.cs`

**Source:** [`src/NocIfc.Api/Contracts/CisaKevResponse.cs`](../../../../src/NocIfc.Api/Contracts/CisaKevResponse.cs)

## KEV response

`CisaKevResponse` exposes local row ID, CVE ID, vendor/product/name, added date, description, required action, and due-date text. `From` performs a direct projection from `CisaKevEntry`; lookback and row limits are enforced by `CisaKevQueries`/controller. JSON field names preserve the existing CISA KEV response contract.
