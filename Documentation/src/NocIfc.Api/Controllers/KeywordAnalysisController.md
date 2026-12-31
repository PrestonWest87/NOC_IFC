# `NocIfc.Api/Controllers/KeywordAnalysisController.cs`

**Source:** [`src/NocIfc.Api/Controllers/KeywordAnalysisController.cs`](../../../../src/NocIfc.Api/Controllers/KeywordAnalysisController.cs)

## Route contract

Base `/api/v1/keyword-analysis`; controller requires the Keyword Analysis page. Seven GET endpoints return overview, sorted keyword stats, category distribution, keyword timeline, matching articles, score buckets, category/keyword matrix, and one category's detail. Query bounds and invalid sort/interval/category values are validated by `KeywordAnalysisQueries`; `ArgumentException` maps to 422.

`POST /recategorize` additionally requires `ai.functions.trigger` and invokes `KeywordAnalysisCommands` to process stored articles in batches. The controller does not perform keyword scoring or SQL. Responses are explicit compatibility DTOs; preserve snake_case and numeric shapes consumed by the charting page. See [Keyword Analysis API](../../../reference/API.md) and [keyword-analysis implementation](../../NocIfc.Application/Features/Threat/KeywordAnalysisQueries.md).
