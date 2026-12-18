# `NocIfc.Api/Contracts/ThreatArticleContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/ThreatArticleContracts.cs`](../../../../src/NocIfc.Api/Contracts/ThreatArticleContracts.cs)

## Article DTO variants

`ThreatArticleResponse` is the shared article projection for triage/dashboard/report flows: identity/title/link/summary/date/source/effective score/category/keywords, pin/bubble/story data, full-content/BLUF, ingestion/enrichment state, and `score_assessment`. The nested assessment exposes automated score, manual boost, legacy score, band/status/confidence/source tier, method version/time, and factor explanations/evidence. Optional detail-only fields (`keywords_with_weights`, total keyword score, IOCs, utility/APT/ransomware flags) are omitted when null.

`From(ThreatArticle)` emits the standard shape without detail-only data; `From(ThreatArticleDetail)` adds matched keyword weights and IOCs; `FromExecutive` adds executive classification booleans. `ThreatArticlePageResponse` wraps `items`, `total`, `total_pages`, and `page` for RSS triage.

`ThreatArticleKeywordResponse` and `ThreatArticleIocResponse` define nested detail shapes. This file does not decide which article fields are authorized or searchable; route permissions and query bounds are applied before mapping. See [`ThreatArticleQueries`](../../NocIfc.Application/Features/Threat/ThreatArticleQueries.md).
