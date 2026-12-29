# `IntelMmrSelector`

**Source:** [`src/NocIfc.Application/Intelligence/Preprocessing/IntelMmrSelector.cs`](../../../../../src/NocIfc.Application/Intelligence/Preprocessing/IntelMmrSelector.cs)

## Selection policy

Selection is constrained by both total token and item-count ceilings. Available floors are applied in fixed order: OT/ICS, Arkansas hazards, KEVs, then cloud. Each defaults to one item; a floor is best-effort and cannot exceed the remaining budget.

The remaining candidates use maximal marginal relevance: query/source relevance is balanced against maximum cosine similarity to already selected items, with a default relevance weight of 0.72. Stable ID ordering breaks ties. Similarity maxima are maintained incrementally to avoid recomputing the full selected-set comparison on every greedy iteration.

Floor classification uses explicit source flags plus bounded domain/tag/entity/text signals. Selection metadata records the rank and score; it does not alter source priority or imply that omitted records are clear.
