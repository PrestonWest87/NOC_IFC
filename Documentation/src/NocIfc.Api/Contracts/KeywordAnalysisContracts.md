# `NocIfc.Api/Contracts/KeywordAnalysisContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/KeywordAnalysisContracts.cs`](../../../../src/NocIfc.Api/Contracts/KeywordAnalysisContracts.cs)

## Analytics response family

This file maps `IKeywordAnalysisStore`/query outputs to explicit page contracts: overview totals/weights/usage, per-keyword trigger/contribution stats, category distribution, timeline points, article matches, score buckets, category matrix, category detail (top words/sources/recent articles), and recategorization counts. All fields are fixed snake_case and response records do not embed SQL or analytics calculations.

`KeywordRecategorizationResponse.From` always labels a successful command result `status:"ok"` and reports total/changed; command exceptions are handled by the controller. Numeric/date bucketing and lowercased keyword behavior belong to the query implementation. See [Keyword Analysis API](../../../reference/API.md).
