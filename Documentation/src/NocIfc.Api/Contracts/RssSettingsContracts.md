# `NocIfc.Api/Contracts/RssSettingsContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/RssSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/RssSettingsContracts.cs)

## RSS settings DTOs

`KeywordWeightUpdateRequest` allows only the `weight` property; unknown members are rejected during JSON binding. Keyword/feed response records map IDs, words/weights, URLs/names/active state; `RssSettingsResponse` combines ordered `keywords` and `feeds`. `KeywordWeightUpdateResponse` wraps the updated record with status.

The contract itself does not validate weight 1–100 or parse bulk import text; `RssSettingsCommands` handles those rules. The same responses are reused by the compatibility admin lists route. See [`SettingsReferenceDirectoriesController`](../Controllers/SettingsReferenceDirectoriesController.md).
