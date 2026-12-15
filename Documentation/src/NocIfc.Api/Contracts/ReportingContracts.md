# `NocIfc.Api/Contracts/ReportingContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/ReportingContracts.cs`](../../../../src/NocIfc.Api/Contracts/ReportingContracts.cs)

## Request/response shapes

The file defines Daily Fusion and custom broadcast bodies, article search (`target`, `days_back`), custom generation (`target`, lookback, article IDs, objective, analyst), and compact `ReportingArticleSearchItem` response. Defaults preserve the UI's report title, lookback, and analyst behavior; controller/command layers enforce length/count bounds.

The article mapper defaults missing nullable article values to empty strings/zero and truncates summary text to 300 characters. `published_date` remains nullable. Full report content is not returned by the search card DTO. See [`ReportingController`](../Controllers/ReportingController.md) for action grants and request limits.
