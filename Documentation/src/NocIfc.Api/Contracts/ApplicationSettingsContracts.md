# `NocIfc.Api/Contracts/ApplicationSettingsContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/ApplicationSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/ApplicationSettingsContracts.cs)

## Global and risk-settings DTOs

`ApplicationSettingsUpdateRequest` rejects unmapped properties and maps public URL, tech stack, monitored ASNs, and failed-login alert controls to a partial update. `ApplicationSettingsResponse` maps resolved values. `RiskScoringSettingsRequest` similarly disallows unknown fields and maps scoring mode, cyber/physical baselines, C/I/L overrides, global/internal offsets, and countermeasures to the feature aggregate; its response preserves nullable values.

These DTOs define names/types only. `ApplicationSettingsCommands` and `RiskScoringCommands` validate ranges, address/recipient content, and permissions. Application settings and risk overrides have separate action grants. See [`ApplicationSettingsController`](../Controllers/ApplicationSettingsController.md).
