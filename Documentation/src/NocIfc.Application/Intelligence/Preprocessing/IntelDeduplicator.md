# `IntelDeduplicator`

**Source:** [`src/NocIfc.Application/Intelligence/Preprocessing/IntelDeduplicator.cs`](../../../../../src/NocIfc.Application/Intelligence/Preprocessing/IntelDeduplicator.cs)

## Deduplication

Deduplication is global across domains. It first unions canonical URL matches (dropping known tracking parameters) or normalized exact-text matches, then generates near-duplicate candidates with four 16-bit SimHash bands and shared-CVE buckets. Fuzzy comparison is bounded to 2,000 sampled characters and requires a minimum length/length ratio plus the configured similarity threshold (default 96/100).

Before fuzzy union, stable numeric identifiers and stable entity tags (CVE, hazard, crime, and cloud-incident IDs) must not conflict. The deterministic union result retains every member/source/domain and uses the longest combined summary/content as its representative, with stable tie-breaks. The SimHash is an efficient candidate filter, not proof that two reports describe the same event.
