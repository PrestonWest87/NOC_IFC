# `NocIfc.Infrastructure/Integrations/Threat/CloudStatusRegionScope.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Threat/CloudStatusRegionScope.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Threat/CloudStatusRegionScope.cs)

## U.S. location policy

`HasUnitedStatesLocation` is shared by cloud-feed ingestion and SQLite cleanup. It recognizes U.S. cloud region identifiers (AWS/GCP `us-*` forms, Azure `eastus`/`westus` and government-region forms), named U.S. regions such as **US East**, and explicit **United States**/**USA** text. North America alone, global-only notices, foreign regions, and entries without U.S. location evidence do not qualify. The same rule is applied to every provider, including Microsoft 365 and configured SAP.

The positive location check is intentional: provider wording changes and unknown foreign names cannot make an unscoped event appear U.S.-based.
