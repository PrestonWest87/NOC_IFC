# `NocIfc.Api/Contracts/RssSettingsContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/RssSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/RssSettingsContracts.cs)

## RSS settings DTOs

`KeywordWeightUpdateRequest` allows only `weight`; feed tier updates allow only `reliability_tier`. Keyword/feed response records map IDs, words/weights, URLs/names/active state, and feed reliability (`unknown` when not specified). `RssSettingsResponse` combines `keywords` and `feeds`. `KeywordWeightUpdateResponse` wraps the updated record with status.

The contract itself does not validate weight/tier allowlists or parse bulk import text; `RssSettingsCommands` handles those rules. The same feed response is returned by administrator tier updates. See [`SettingsReferenceDirectoriesController`](../Controllers/SettingsReferenceDirectoriesController.md).
